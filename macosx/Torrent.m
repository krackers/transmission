/******************************************************************************
 * Copyright (c) 2006-2012 Transmission authors and contributors
 *
 * Permission is hereby granted, free of charge, to any person obtaining a
 * copy of this software and associated documentation files (the "Software"),
 * to deal in the Software without restriction, including without limitation
 * the rights to use, copy, modify, merge, publish, distribute, sublicense,
 * and/or sell copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
 * DEALINGS IN THE SOFTWARE.
 *****************************************************************************/

#include <libtransmission/transmission.h>
#include <libtransmission/error.h>
#include <libtransmission/log.h>
#include <libtransmission/utils.h> // tr_new()

#import "Torrent.h"
#import "GroupsController.h"
#import "FileListNode.h"
#import "NSApplicationAdditions.h"
#import "NSStringAdditions.h"
#import "TrackerNode.h"

#define kPiecesBarMaxPieces (18*18)
#define ETA_IDLE_DISPLAY_SEC (2*60)

// Takes ownership of a libtransmission-allocated buffer. freeBuffer runs when the NSData is
// deallocated, normally on main after the completion has finished with it.
static NSData * TRDataOwningBuffer(void * bytes, NSUInteger length, void (^freeBuffer)(void * bytes))
{
    if (bytes == NULL || length == 0)
        return nil;
    return [[NSData alloc] initWithBytesNoCopy: bytes length: length
                                   deallocator: ^(void * b, NSUInteger len) { freeBuffer(b); }];
}

// Immutable, so it's safe to read from the libtransmission thread
static NSData * TRIdDataForTorrents(NSArray * torrents)
{
    NSMutableData * data = [NSMutableData dataWithLength: [torrents count] * sizeof(int)];
    int * ids = [data mutableBytes];
    NSUInteger i = 0;
    for (Torrent * torrent in torrents)
        ids[i++] = [torrent torrentId];
    return [data copy];
}

// Accessed from main thread only
// Sequence number to avoid writing stale stat result on delayed callback
static uint64_t gStatSeq;

@interface Torrent (Private)

- (id) initWithPath: (NSString *) path hash: (NSString *) hashString torrentStruct: (tr_torrent *) torrentStruct
        magnetAddress: (NSString *) magnetAddress lib: (tr_session *) lib
        groupValue: (NSNumber *) groupValue
        removeWhenFinishSeeding: (NSNumber *) removeWhenFinishSeeding
        downloadFolder: (NSString *) downloadFolder
        legacyIncompleteFolder: (NSString *) incompleteFolder;

- (void) createFileList;
- (void) insertPathForComponents: (NSArray *) components withComponentIndex: (NSUInteger) componentIndex forParent: (FileListNode *) parent fileSize: (uint64_t) size
    index: (NSInteger) index flatList: (NSMutableArray *) flatFileList;
- (void) sortFileList: (NSMutableArray *) fileNodes;

- (void) startQueue;
- (void) completenessChange: (tr_completeness) status wasRunning: (BOOL) wasRunning;
- (void) ratioLimitHit;
- (void) idleLimitHit;
- (void) metadataRetrieved;
- (void)renameFinished: (BOOL) success nodes: (NSArray *) nodes completionHandler: (void (^)(BOOL)) completionHandler oldPath: (NSString *) oldPath newName: (NSString *) newName;

- (BOOL) shouldShowEta;
- (NSString *) etaString;

- (BOOL) applyStat: (const tr_stat *) stat;

- (void) setTimeMachineExclude: (BOOL) exclude;
- (void) withHandleOnLibThread: (id (^)(tr_torrent * tor)) work
                    completion: (void (^)(BOOL found, id result)) completion;

- (NSArray *) peerDictsFromStats: (const tr_peer_stat *) peers count: (int) totalPeers;
- (NSArray *) webSeedDictsFromSpeeds: (const double *) dlSpeeds count: (int) size;
- (NSString *) computeTrackerSortKey;

@end

static NSMapTable * liveTorrents(void)
{
    static NSMapTable * table;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ table = [NSMapTable strongToWeakObjectsMapTable]; });
    return table;
}

// Called from the libtransmission thread, which owns tor, so reading its id is safe.
static void dispatchToTorrent(tr_torrent * tor, void (^block)(Torrent * torrent))
{
    NSNumber * torrentId = @(tr_torrentId(tor));
    dispatch_async(dispatch_get_main_queue(), ^{
        Torrent * torrent = [liveTorrents() objectForKey: torrentId];
        if (torrent)
            block(torrent);
    });
}

void startQueueCallback(tr_torrent * tor, void * torrentData)
{
    dispatchToTorrent(tor, ^(Torrent * torrent) { [torrent startQueue]; });
}

void completenessChangeCallback(tr_torrent * tor, tr_completeness status, bool wasRunning, void * torrentData)
{
    dispatchToTorrent(tor, ^(Torrent * torrent) { [torrent completenessChange: status wasRunning: wasRunning]; });
}

void ratioLimitHitCallback(tr_torrent * tor, void * torrentData)
{
    dispatchToTorrent(tor, ^(Torrent * torrent) { [torrent ratioLimitHit]; });
}

void idleLimitHitCallback(tr_torrent * tor, void * torrentData)
{
    dispatchToTorrent(tor, ^(Torrent * torrent) { [torrent idleLimitHit]; });
}

void metadataCallback(tr_torrent * tor, void * torrentData)
{
    dispatchToTorrent(tor, ^(Torrent * torrent) { [torrent metadataRetrieved]; });
}

void renameCallback(tr_torrent * torrent, const char * oldPathCharString, const char * newNameCharString, int error, void * contextInfo)
{
    @autoreleasepool {
        NSString * oldPath = @(oldPathCharString);
        NSString * newName = @(newNameCharString);

        dispatch_async(dispatch_get_main_queue(), ^{
            NSDictionary * contextDict = (__bridge_transfer NSDictionary *)contextInfo;
            Torrent * torrentObject = contextDict[@"Torrent"];
            [torrentObject renameFinished: error == 0 nodes: contextDict[@"Nodes"] completionHandler: contextDict[@"CompletionHandler"] oldPath: oldPath newName: newName];
        });
    }
}

bool trashDataFile(const char * filename, tr_error ** error)
{
    if (filename == NULL)
        return false;

    @autoreleasepool
    {
        NSError * localError;
        if (![Torrent trashFile: @(filename) error: &localError])
        {
            tr_error_set_literal(error, [localError code], [[localError description] UTF8String]);
            return false;
        }
    }

    return true;
}

@implementation Torrent

#warning remove ivars in header when 64-bit only (or it compiles in 32-bit mode)
@synthesize removeWhenFinishSeeding = fRemoveWhenFinishSeeding;

- (id) initWithPath: (NSString *) path location: (NSString *) location deleteTorrentFile: (BOOL) torrentDelete
        lib: (tr_session *) lib
{
    self = [self initWithPath: path hash: nil torrentStruct: NULL magnetAddress: nil lib: lib
            groupValue: nil
            removeWhenFinishSeeding: nil
            downloadFolder: location
            legacyIncompleteFolder: nil];

    if (self)
    {
        if (torrentDelete && ![[self torrentLocation] isEqualToString: path])
            [Torrent trashFile: path error: nil];
    }
    return self;
}

- (id) initWithTorrentStruct: (tr_torrent *) torrentStruct lib: (tr_session *) lib
{
    self = [self initWithPath: nil hash: nil torrentStruct: torrentStruct magnetAddress: nil lib: lib
            groupValue: nil
            removeWhenFinishSeeding: nil
            downloadFolder: nil
            legacyIncompleteFolder: nil];

    return self;
}

- (id) initWithMagnetAddress: (NSString *) address location: (NSString *) location lib: (tr_session *) lib
{
    self = [self initWithPath: nil hash: nil torrentStruct: nil magnetAddress: address
            lib: lib groupValue: nil
            removeWhenFinishSeeding: nil
            downloadFolder: location legacyIncompleteFolder: nil];

    return self;
}

- (id) initWithHistory: (NSDictionary *) history lib: (tr_session *) lib forcePause: (BOOL) pause
{
    self = [self initWithPath: history[@"InternalTorrentPath"]
                hash: history[@"TorrentHash"]
                torrentStruct: NULL
                magnetAddress: nil
                lib: lib
                groupValue: history[@"GroupValue"]
                removeWhenFinishSeeding: history[@"RemoveWhenFinishSeeding"]
                downloadFolder: history[@"DownloadFolder"] //upgrading from versions < 1.80
                legacyIncompleteFolder: [history[@"UseIncompleteFolder"] boolValue] //upgrading from versions < 1.80
                                        ? history[@"IncompleteFolder"] : nil];

    if (self)
    {
        //start transfer
        NSNumber * active;
        if (!pause && (active = history[@"Active"]) && [active boolValue])
        {
            [self update];
            [self startTransferNoQueue];
        }

        //upgrading from versions < 1.30: get old added, activity, and done dates
        NSDate * date;
        if ((date = history[@"Date"]))
            tr_torrentSetAddedDate(fHandle, [date timeIntervalSince1970]);
        if ((date = history[@"DateActivity"]))
            tr_torrentSetActivityDate(fHandle, [date timeIntervalSince1970]);
        if ((date = history[@"DateCompleted"]))
            tr_torrentSetDoneDate(fHandle, [date timeIntervalSince1970]);

        //upgrading from versions < 1.60: get old stop ratio settings
        NSNumber * ratioSetting;
        if ((ratioSetting = history[@"RatioSetting"]))
        {
            switch ([ratioSetting intValue])
            {
                case NSOnState: [self setRatioSetting: TR_RATIOLIMIT_SINGLE]; break;
                case NSOffState: [self setRatioSetting: TR_RATIOLIMIT_UNLIMITED]; break;
                case NSMixedState: [self setRatioSetting: TR_RATIOLIMIT_GLOBAL]; break;
            }
        }
        NSNumber * ratioLimit;
        if ((ratioLimit = history[@"RatioLimit"]))
            [self setRatioLimit: [ratioLimit floatValue]];
    }
    return self;
}

- (NSDictionary *) history
{
    return @{
            @"InternalTorrentPath": [self torrentLocation],
            @"TorrentHash": [self hashString],
            @"Active": @([self isActive]),
            @"WaitToStart": @([self waitingToStart]),
            @"GroupValue": @(fGroupValue),
            @"RemoveWhenFinishSeeding": @(fRemoveWhenFinishSeeding)};
}

- (void) dealloc
{
    [[NSNotificationCenter defaultCenter] removeObserver: self];
    tr_metainfoFree(&fInfo);
}

- (NSString *) description
{
    return [@"Torrent: " stringByAppendingString: [self name]];
}

- (id) copyWithZone: (NSZone *) zone
{
    return self;
}

- (void) closeRemoveTorrent: (BOOL) trashFiles
{
    if (fHandle == NULL) //already removed
        return;

    //allow the file to be indexed by Time Machine
    [self setTimeMachineExclude: NO];

    tr_torrent * handle = fHandle;
    //nothing on the main thread should touch the handle after this point
    fHandle = NULL;

    [liveTorrents() removeObjectForKey: @(fTorrentId)];
    tr_torrentRemove(handle, trashFiles, trashDataFile);
}


- (void) changeDownloadFolderBeforeUsing: (NSString *) folder determinationType: (TorrentDeterminationType) determinationType
{
    //if data existed in original download location, unexclude it before changing the location
    [self setTimeMachineExclude: NO];

    tr_torrentSetDownloadDir(fHandle, [folder UTF8String]);

    //re-evaluate the exclusion for the new location
    fTimeMachineExcludeInitialized = NO;
    fTimeMachineExcludeLastHaveTotal = 0;

    fDownloadFolderDetermination = determinationType;
}

- (NSString *) currentDirectory
{
    if (!fHandle) {
        return nil;
    }
    char * dir = tr_torrentCopyCurrentDir(fHandle);
    NSString * result = dir != NULL ? @(dir) : nil;
    tr_free(dir);
    return result;
}

- (NSIndexSet *) previousFinishedPieces
{
    //if the torrent hasn't been seen in a bit, and therefore hasn't been refreshed, return nil
    if (fPreviousFinishedIndexesDate && [fPreviousFinishedIndexesDate timeIntervalSinceNow] > -2.0)
        return fPreviousFinishedIndexes;
    else
        return nil;
}

- (void) fetchPieceInfoOfSize: (NSInteger) size
                   completion: (void (^)(NSData * availability, NSData * amountFinished)) completion
{
    [self withHandleOnLibThread: ^id (tr_torrent * tor) {
        if (size <= 0 || !tr_torrentHasMetadata(tor))
            return nil;
        NSMutableData * availability = [[NSMutableData alloc] initWithLength: size * sizeof(int8_t)];
        NSMutableData * amounts = [[NSMutableData alloc] initWithLength: size * sizeof(float)];
        tr_torrentAvailability(tor, [availability mutableBytes], (int)size);
        tr_torrentAmountFinished(tor, [amounts mutableBytes], (int)size);
        return @[ availability, amounts ];
    } completion: ^(BOOL found, NSArray * result) {
        completion(result[0], result[1]); // both nil if removed or still a magnet
    }];
}

- (void) setPreviousFinishedPieces: (NSIndexSet *) indexes
{
    fPreviousFinishedIndexes = indexes;

    fPreviousFinishedIndexesDate = indexes != nil ? [[NSDate alloc] init] : nil;
}

- (void) update
{
    [Torrent updateTorrents: @[ self ]];
}

+ (void) updateTorrents: (NSArray *) torrents
{
    const NSUInteger count = [torrents count];
    if (count == 0)
        return;

    int * ids = malloc(count * sizeof(int));
    // No need to check for "valid" torrents since we're passing ID and 
    // libtransmission returns -1 for IDs that have been removed
    for (NSUInteger i = 0; i < count; i++)
        ids[i] = [(Torrent *)torrents[i] torrentId];
    tr_stat * stats = tr_torrentStatBatchById(((Torrent *)torrents[0])->fSession, ids, (int)count);
    free(ids);

    if (stats == NULL)
        return;

    // Assign stats and post notifications
    for (NSUInteger i = 0; i < count; i++)
    {
        if (stats[i].id == -1)
            continue; // skip invalid stats

        Torrent * torrent = torrents[i];
        BOOL changed = [torrent applyStat: &stats[i]];
        torrent->fStatSeq = ++gStatSeq;
        if (changed) {
            //posting asynchronously with coalescing to prevent stack overflow on lots of torrents changing state at the same time
            [[NSNotificationQueue defaultQueue] enqueueNotification: [NSNotification notificationWithName: @"UpdateQueue" object: torrent]
                                                       postingStyle: NSPostASAP
                                                       coalesceMask: NSNotificationCoalescingOnName
                                                           forModes: nil];
        }
    }

    tr_free(stats);
}

- (void) startTransferIgnoringQueue: (BOOL) ignoreQueue
{
    if ([self alertForRemainingDiskSpace])
    {
        ignoreQueue ? tr_torrentStartNow(fHandle) : tr_torrentStart(fHandle);
        [self update];

        //capture, specifically, stop-seeding settings changing to unlimited
        [[NSNotificationCenter defaultCenter] postNotificationName: @"UpdateOptions" object: nil];
    }
}

- (void) startTransferNoQueue
{
    [self startTransferIgnoringQueue: YES];
}

- (void) startTransfer
{
    [self startTransferIgnoringQueue: NO];
}

- (void) stopTransfer
{
    tr_torrentStop(fHandle);
    [self update];
}

- (void) sleep
{
    if ((fResumeOnWake = [self isActive]))
        tr_torrentStop(fHandle);
}

- (void) wakeUp
{
    if (fResumeOnWake)
    {
        tr_logAddNamedInfo( fInfo.name, "restarting because of wakeUp" );
        tr_torrentStart(fHandle);
    }
}

- (int) torrentId {
    return fTorrentId;
}

- (NSInteger) queuePosition
{
    return fStat.queuePosition;
}

- (void) setQueuePosition: (NSUInteger) index
{
    tr_torrentSetQueuePosition(fHandle, index);
}

- (void) manualAnnounce
{
    tr_torrentManualUpdate(fHandle);
}

- (BOOL) canManualAnnounce
{
    if (!fHandle)
        return false;
    return tr_torrentCanManualUpdate(fHandle);
}

- (void) resetCache
{
    if (!fHandle)
        return;
    tr_torrentVerify(fHandle, NULL, NULL);
    [self update];
}

- (BOOL) isMagnet
{
    return fInfo.fileCount == 0;
}

- (NSString *) magnetLink
{
    char *link = tr_torrentInfoGetMagnetLink(&fInfo);
    NSString *result = link != NULL ? [NSString stringWithUTF8String: link] : nil;
    tr_free(link);
    return result;
}

- (CGFloat) ratio
{
    return fStat.ratio;
}

- (tr_ratiolimit) ratioSetting
{
    return tr_torrentGetRatioMode(fHandle);
}

- (void) setRatioSetting: (tr_ratiolimit) setting
{
    tr_torrentSetRatioMode(fHandle, setting);
    [self update];
}

- (CGFloat) ratioLimit
{
    return tr_torrentGetRatioLimit(fHandle);
}

- (void) setRatioLimit: (CGFloat) limit
{
    NSParameterAssert(limit >= 0);

    tr_torrentSetRatioLimit(fHandle, limit);
    [self update];
}

- (CGFloat) progressStopRatio
{
    return fStat.seedRatioPercentDone;
}

- (tr_idlelimit) idleSetting
{
    return tr_torrentGetIdleMode(fHandle);
}

- (void) setIdleSetting: (tr_idlelimit) setting
{
    tr_torrentSetIdleMode(fHandle, setting);
}

- (NSUInteger) idleLimitMinutes
{
    return tr_torrentGetIdleLimit(fHandle);
}

- (void) setIdleLimitMinutes: (NSUInteger) limit
{
    NSParameterAssert(limit > 0);

    tr_torrentSetIdleLimit(fHandle, limit);
}

- (BOOL) usesSpeedLimit: (BOOL) upload
{
    return tr_torrentUsesSpeedLimit(fHandle, upload ? TR_UP : TR_DOWN);
}

- (void) setUseSpeedLimit: (BOOL) use upload: (BOOL) upload
{
    tr_torrentUseSpeedLimit(fHandle, upload ? TR_UP : TR_DOWN, use);
}

- (NSInteger) speedLimit: (BOOL) upload
{
    return tr_torrentGetSpeedLimit_KBps(fHandle, upload ? TR_UP : TR_DOWN);
}

- (void) setSpeedLimit: (NSInteger) limit upload: (BOOL) upload
{
    tr_torrentSetSpeedLimit_KBps(fHandle, upload ? TR_UP : TR_DOWN, limit);
}

- (BOOL) usesGlobalSpeedLimit
{
    return tr_torrentUsesSessionLimits(fHandle);
}

- (void) setUseGlobalSpeedLimit: (BOOL) use
{
    tr_torrentUseSessionLimits(fHandle, use);
}

- (void) setMaxPeerConnect: (uint16_t) count
{
    NSParameterAssert(count > 0);

    tr_torrentSetPeerLimit(fHandle, count);
}

- (uint16_t) maxPeerConnect
{
    return tr_torrentGetPeerLimit(fHandle);
}
- (BOOL) waitingToStart
{
    return fStat.activity == TR_STATUS_DOWNLOAD_WAIT || fStat.activity == TR_STATUS_SEED_WAIT;
}

- (tr_priority_t) priority
{
    return tr_torrentGetPriority(fHandle);
}

- (void) setPriority: (tr_priority_t) priority
{
    return tr_torrentSetPriority(fHandle, priority);
}

+ (BOOL) trashFile: (NSString *) path error: (NSError **) error
{
    NSFileManager * fileManager = [NSFileManager defaultManager];
    NSURL * url = [NSURL fileURLWithPath: path];

    //attempt to move to trash
    //unlike NSWorkspace's performFileOperation:,
    // this is safe to call off the main thread (libtransmission calls us from its event thread)
    NSError * trashError = nil;
    if ([fileManager trashItemAtURL: url resultingItemURL: NULL error: &trashError])
        return YES;

    //only fall back to deleting outright if the volume has no Trash (e.g. network shares)
    //any other failure (permissions, file in use, etc.) is reported rather than turned into a permanent delete
    const BOOL volumeHasNoTrash = [[trashError domain] isEqualToString: NSCocoaErrorDomain]
                                    && [trashError code] == NSFeatureUnsupportedError;
    if (!volumeHasNoTrash)
    {
        NSLog(@"Could not trash %@: %@", path, [trashError localizedDescription]);
        if (error != nil)
            *error = trashError;
        return NO;
    }

    NSError * removeError = nil;
    if (![fileManager removeItemAtURL: url error: &removeError])
    {
        NSLog(@"Could not remove %@ (volume does not support the Trash): %@", path, [removeError localizedDescription]);
        if (error != nil)
            *error = removeError;
        return NO;
    }

    NSLog(@"Removed %@ (volume does not support the Trash)", path);
    return YES;
}


- (void) moveTorrentDataFileTo: (NSString *) folder
{
    NSString * oldFolder = [self currentDirectory];
    if ([oldFolder isEqualToString: folder])
        return;

    //check if moving inside itself
    NSArray * oldComponents = [oldFolder pathComponents],
            * newComponents = [folder pathComponents];
    const NSUInteger oldCount = [oldComponents count];

    if (oldCount < [newComponents count] && [newComponents[oldCount] isEqualToString: [self name]]
        && [folder hasPrefix: oldFolder])
    {
        NSAlert * alert = [[NSAlert alloc] init];
        [alert setMessageText: NSLocalizedString(@"A folder cannot be moved to inside itself.",
                                                    "Move inside itself alert -> title")];
        [alert setInformativeText: [NSString stringWithFormat:
                        NSLocalizedString(@"The move operation of \"%@\" cannot be done.",
                                            "Move inside itself alert -> message"), [self name]]];
        [alert addButtonWithTitle: NSLocalizedString(@"OK", "Move inside itself alert -> button")];

        [alert runModal];

        return;
    }

    volatile int status;
    tr_torrentSetLocation(fHandle, [folder UTF8String], YES, NULL, &status);

    while (status == TR_LOC_MOVING) //block while moving (for now)
        [NSThread sleepForTimeInterval: 0.05];

    if (status == TR_LOC_DONE)
        [[NSNotificationCenter defaultCenter] postNotificationName: @"UpdateStats" object: nil];
    else
    {
        NSAlert * alert = [[NSAlert alloc] init];
        [alert setMessageText: NSLocalizedString(@"There was an error moving the data file.", "Move error alert -> title")];
        [alert setInformativeText: [NSString stringWithFormat:
                NSLocalizedString(@"The move operation of \"%@\" cannot be done.", "Move error alert -> message"), [self name]]];
        [alert addButtonWithTitle: NSLocalizedString(@"OK", "Move error alert -> button")];

        [alert runModal];
    }

    [self updateTimeMachineExclude];
}

- (void) copyTorrentFileTo: (NSString *) path
{
    [[NSFileManager defaultManager] copyItemAtPath: [self torrentLocation] toPath: path error: NULL];
}

- (BOOL) alertForRemainingDiskSpace
{
    if ([self allDownloaded] || ![fDefaults boolForKey: @"WarningRemainingSpace"])
        return YES;

    NSString * downloadFolder = [self currentDirectory];
    NSDictionary * systemAttributes;
    if ((systemAttributes = [[NSFileManager defaultManager] attributesOfFileSystemForPath: downloadFolder error: NULL]))
    {
        const uint64_t remainingSpace = [systemAttributes[NSFileSystemFreeSize] unsignedLongLongValue];

        //if the remaining space is greater than the size left, then there is enough space regardless of preallocation
        if (remainingSpace < [self sizeLeft] && remainingSpace < tr_torrentGetBytesLeftToAllocate(fHandle))
        {
            NSString * volumeName = [[NSFileManager defaultManager] componentsToDisplayForPath: downloadFolder][0];

            NSAlert * alert = [[NSAlert alloc] init];
            [alert setMessageText: [NSString stringWithFormat:
                                    NSLocalizedString(@"Not enough remaining disk space to download \"%@\" completely.",
                                        "Torrent disk space alert -> title"), [self name]]];
            [alert setInformativeText: [NSString stringWithFormat: NSLocalizedString(@"The transfer will be paused."
                                        " Clear up space on %@ or deselect files in the torrent inspector to continue.",
                                        "Torrent disk space alert -> message"), volumeName]];
            [alert addButtonWithTitle: NSLocalizedString(@"OK", "Torrent disk space alert -> button")];
            [alert addButtonWithTitle: NSLocalizedString(@"Download Anyway", "Torrent disk space alert -> button")];

            [alert setShowsSuppressionButton: YES];
            [[alert suppressionButton] setTitle: NSLocalizedString(@"Do not check disk space again",
                                                    "Torrent disk space alert -> button")];

            const NSInteger result = [alert runModal];
            if ([[alert suppressionButton] state] == NSOnState)
                [fDefaults setBool: NO forKey: @"WarningRemainingSpace"];

            return result != NSAlertFirstButtonReturn;
        }
    }
    return YES;
}

- (NSImage *) icon
{
    if ([self isMagnet])
        return [NSImage imageNamed: @"Magnet"];

    if (!fIcon)
        fIcon = [self isFolder] ? [NSImage imageNamed: NSImageNameFolder]
                                : [[NSWorkspace sharedWorkspace] iconForFileType: [[self name] pathExtension]];
    return fIcon;
}

- (NSString *) name
{
    return fInfo.name != NULL ? @(fInfo.name) : fHashString;
}

- (BOOL) isFolder
{
    return fInfo.isFolder;
}

- (uint64_t) size
{
    return fInfo.totalSize;
}

- (uint64_t) sizeLeft
{
    return fStat.leftUntilDone;
}

- (void) appendTrackerNodesFromStats: (const tr_tracker_stat *) stats count: (int) count to: (NSMutableArray *) trackers
{
    int prevTier = -1;
    for (int i = 0; i < count; ++i)
    {
        if (stats[i].tier != prevTier)
        {
            [trackers addObject: @{ @"Tier" : @(stats[i].tier + 1), @"Name" : [self name] }];
            prevTier = stats[i].tier;
        }
        [trackers addObject: [[TrackerNode alloc] initWithTrackerStat: (tr_tracker_stat *)&stats[i] torrent: self]];
    }
}

+ (void) fetchTrackerStatsForTorrents: (NSArray *) torrents completion: (void (^)(NSMutableArray * trackers)) completion
{
    const NSUInteger n = [torrents count];
    if (n == 0)
    {
        dispatch_async(dispatch_get_main_queue(), ^{ completion([NSMutableArray array]); });
        return;
    }

    tr_session * const session = ((Torrent *)torrents[0])->fSession;
    NSData * const idData = TRIdDataForTorrents(torrents);

    TRRunOnLibThread(session, ^id {
        const int * ids = [idData bytes];
        NSMutableArray * perTorrent = [[NSMutableArray alloc] initWithCapacity: n];
        for (NSUInteger i = 0; i < n; i++)
        {
            tr_torrent * tor = tr_torrentFindLiveFromId(session, ids[i]);
            int count = 0;
            tr_tracker_stat * stats = tor != NULL ? tr_torrentTrackers(tor, &count) : NULL;
            NSData * data = TRDataOwningBuffer(stats, count * sizeof(tr_tracker_stat),
                                               ^(void * b) { tr_torrentTrackersFree(b, count); });
            [perTorrent addObject: data ?: [NSNull null]]; // removed, or no trackers
        }
        return perTorrent;
    }, ^(NSArray * perTorrent) {
        const int * ids = [idData bytes];
        NSMutableArray * trackers = [NSMutableArray array];
        for (NSUInteger i = 0; i < n; i++)
        {
            NSData * data = perTorrent[i];
            Torrent * torrent = [Torrent torrentForId: ids[i]]; // nil if removed meanwhile
            if (!torrent || (id)data == [NSNull null])
                continue;
            [torrent appendTrackerNodesFromStats: [data bytes]
                                           count: (int)([data length] / sizeof(tr_tracker_stat)) to: trackers];
        }
        completion(trackers);
    });
}

- (NSArray *) allTrackersFlat
{
    NSMutableArray * allTrackers = [NSMutableArray arrayWithCapacity: fInfo.trackerCount];

    for (NSInteger i=0; i < fInfo.trackerCount; i++)
        [allTrackers addObject: @(fInfo.trackers[i].announce)];

    return allTrackers;
}

- (BOOL) addTrackerToNewTier: (NSString *) tracker
{
    [self refreshMetaInfo]; // pick up trackers changed elsewhere (e.g. RPC)
    tracker = [tracker stringByTrimmingCharactersInSet: [NSCharacterSet whitespaceAndNewlineCharacterSet]];

    if ([tracker rangeOfString: @"://"].location == NSNotFound)
        tracker = [@"http://" stringByAppendingString: tracker];

    //recreate the tracker structure
    const int oldTrackerCount = fInfo.trackerCount;
    tr_tracker_info * trackerStructs = tr_new0(tr_tracker_info, oldTrackerCount+1);
    int maxTier = -1;
    for (int i = 0; i < oldTrackerCount; ++i) {
        trackerStructs[i] = fInfo.trackers[i];
        maxTier = MAX(maxTier, trackerStructs[i].tier);
    }

    trackerStructs[oldTrackerCount].announce = (char *)[tracker UTF8String];
    trackerStructs[oldTrackerCount].tier = maxTier + 1;
    trackerStructs[oldTrackerCount].id = oldTrackerCount;

    const BOOL success = tr_torrentSetAnnounceList(fHandle, trackerStructs, oldTrackerCount+1);
    tr_free(trackerStructs);
    [self refreshMetaInfo];

    return success;
}

- (void) removeTrackers: (NSSet *) trackers
{
    [self refreshMetaInfo]; // pick up trackers changed elsewhere (e.g. RPC)

    //recreate the tracker structure
    tr_tracker_info * trackerStructs = tr_new0(tr_tracker_info, fInfo.trackerCount);

    NSUInteger newCount = 0;
    for (NSUInteger i = 0; i < fInfo.trackerCount; i++)
    {
        if (![trackers containsObject: @(fInfo.trackers[i].announce)])
            trackerStructs[newCount++] = fInfo.trackers[i];
    }

    const BOOL success = tr_torrentSetAnnounceList(fHandle, trackerStructs, newCount);
    NSAssert(success, @"Removing tracker addresses failed");

    tr_free(trackerStructs);
    [self refreshMetaInfo];
}

- (NSString *) comment
{
    return fInfo.comment ? @(fInfo.comment) : @"";
}

- (NSString *) creator
{
    return fInfo.creator ? @(fInfo.creator) : @"";
}

- (NSDate *) dateCreated
{
    NSInteger date = fInfo.dateCreated;
    return date > 0 ? [NSDate dateWithTimeIntervalSince1970: date] : nil;
}

- (NSInteger) pieceSize
{
    return fInfo.pieceSize;
}

- (NSInteger) pieceCount
{
    return fInfo.pieceCount;
}

- (NSString *) hashString
{
    return fHashString;
}

- (BOOL) privateTorrent
{
    return fInfo.isPrivate;
}

- (NSString *) torrentLocation
{
    return fInfo.torrent ? @(fInfo.torrent) : @"";
}

- (NSString *) dataLocation
{
    if (!fHandle)
        return nil;
    if ([self isMagnet])
        return nil;

    if ([self isFolder])
    {
        NSString * dataLocation = [[self currentDirectory] stringByAppendingPathComponent: [self name]];

        if (![[NSFileManager defaultManager] fileExistsAtPath: dataLocation])
            return nil;

        return dataLocation;
    }
    else
    {
        char * location = tr_torrentFindFile(fHandle, 0);
        if (location == NULL)
            return nil;

        NSString * dataLocation = @(location);
        free(location);

        return dataLocation;
    }
}

- (NSString *) fileLocation: (FileListNode *) node
{
    if ([node isFolder])
    {
        NSString * basePath = [[node path] stringByAppendingPathComponent: [node name]];
        NSString * dataLocation = [[self currentDirectory] stringByAppendingPathComponent: basePath];

        if (![[NSFileManager defaultManager] fileExistsAtPath: dataLocation])
            return nil;

        return dataLocation;
    }
    else
    {
        char * location = tr_torrentFindFile(fHandle, [[node indexes] firstIndex]);
        if (location == NULL)
            return nil;

        NSString * dataLocation = @(location);
        free(location);

        return dataLocation;
    }
}

- (void) renameTorrent: (NSString *) newName completionHandler: (void (^)(BOOL didRename)) completionHandler
{
    NSParameterAssert(newName != nil);
    NSParameterAssert(![newName isEqualToString: @""]);

    NSDictionary * contextInfo = @{ @"Torrent" : self, @"CompletionHandler" : [completionHandler copy] };

    tr_torrentRenamePath(fHandle, fInfo.name, [newName UTF8String], renameCallback, (__bridge_retained void *)(contextInfo));
}

- (void) renameFileNode: (FileListNode *) node withName: (NSString *) newName completionHandler: (void (^)(BOOL didRename)) completionHandler
{
    NSParameterAssert([node torrent] == self);
    NSParameterAssert(newName != nil);
    NSParameterAssert(![newName isEqualToString: @""]);

    NSDictionary * contextInfo = @{ @"Torrent" : self, @"Nodes" : @[ node ], @"CompletionHandler" : [completionHandler copy] };

    NSString * oldPath = [[node path] stringByAppendingPathComponent: [node name]];
    tr_torrentRenamePath(fHandle, [oldPath UTF8String], [newName UTF8String], renameCallback, (__bridge_retained void *)(contextInfo));
}

- (CGFloat) progress
{
    return fStat.percentComplete;
}

- (CGFloat) progressDone
{
    return fStat.percentDone;
}

- (CGFloat) progressLeft
{
    if ([self size] == 0) //magnet links
        return 0.0;

    return (CGFloat)[self sizeLeft] / [self size];
}

- (CGFloat) checkingProgress
{
    return fStat.recheckProgress;
}

- (CGFloat) availableDesired
{
    return (CGFloat)fStat.desiredAvailable / [self sizeLeft];
}

- (BOOL) isActive
{
    return fStat.activity != TR_STATUS_STOPPED && fStat.activity != TR_STATUS_DOWNLOAD_WAIT && fStat.activity != TR_STATUS_SEED_WAIT;
}

- (BOOL) isSeeding
{
    return fStat.activity == TR_STATUS_SEED;
}

- (BOOL) isChecking
{
    return fStat.activity == TR_STATUS_CHECK || fStat.activity == TR_STATUS_CHECK_WAIT;
}

- (BOOL) isCheckingWaiting
{
    return fStat.activity == TR_STATUS_CHECK_WAIT;
}

- (BOOL) allDownloaded
{
    return [self sizeLeft] == 0 && ![self isMagnet];
}

- (BOOL) isComplete
{
    return [self progress] >= 1.0;
}

- (BOOL) isFinishedSeeding
{
    return fStat.finished;
}

- (BOOL) isError
{
    return fStat.error == TR_STAT_LOCAL_ERROR;
}

- (BOOL) isAnyErrorOrWarning
{
    return fStat.error != TR_STAT_OK;
}

- (NSString *) errorMessage
{
    if (![self isAnyErrorOrWarning])
        return @"";

    NSString * error;
    if (!(error = @(fStat.errorString))
        && !(error = [NSString stringWithCString: fStat.errorString encoding: NSISOLatin1StringEncoding]))
        error = [NSString stringWithFormat: @"(%@)", NSLocalizedString(@"unreadable error", "Torrent -> error string unreadable")];

    //libtransmission uses "Set Location", Mac client uses "Move data file to..." - very hacky!
    error = [error stringByReplacingOccurrencesOfString: @"Set Location" withString: [@"Move Data File To" stringByAppendingEllipsis]];

    return error;
}

- (NSUInteger) webSeedCount
{
    return fInfo.webseedCount;
}

+ (void) fetchPeersForTorrents: (NSArray *) torrents
                    completion: (void (^)(NSArray * peers, NSArray * webSeeds)) completion
{
    const NSUInteger n = [torrents count];
    if (n == 0)
    {
        dispatch_async(dispatch_get_main_queue(), ^{ completion(@[], @[]); });
        return;
    }

    tr_session * const session = ((Torrent *)torrents[0])->fSession;
    NSData * const idData = TRIdDataForTorrents(torrents);
    const int count = (int)n;

    TRRunOnLibThread(session, ^id {
        tr_torrent_peers * results = tr_torrentPeersBatchById(session, [idData bytes], count);
        return TRDataOwningBuffer(results, n * sizeof(tr_torrent_peers),
                                  ^(void * b) { tr_torrentPeersBatchFree(b, count); });
    }, ^(NSData * data) {
        const tr_torrent_peers * results = [data bytes];
        NSMutableArray * peers = [NSMutableArray array];
        NSMutableArray * webSeeds = [NSMutableArray array];
        for (NSUInteger i = 0; results != NULL && i < n; i++)
        {
            if (results[i].id == -1)
                continue;
            Torrent * torrent = [Torrent torrentForId: results[i].id]; // nil if closeRemoveTorrent ran meanwhile
            if (!torrent)
                continue;
            [peers addObjectsFromArray: [torrent peerDictsFromStats: results[i].peers count: results[i].peerCount]];
            [webSeeds addObjectsFromArray: [torrent webSeedDictsFromSpeeds: results[i].webSpeeds_KBps
                                                                     count: results[i].webseedCount]];
        }
        completion(peers, webSeeds);
    });
}

- (NSString *) progressString
{
    if ([self isMagnet])
    {
        NSString * progressString = fStat.metadataPercentComplete > 0.0
                    ? [NSString stringWithFormat: NSLocalizedString(@"%@ of torrent metadata retrieved",
                        "Torrent -> progress string"), [NSString percentString: fStat.metadataPercentComplete longDecimals: YES]]
                    : NSLocalizedString(@"torrent metadata needed", "Torrent -> progress string");

        return [NSString stringWithFormat: @"%@ - %@", NSLocalizedString(@"Magnetized transfer", "Torrent -> progress string"),
                                            progressString];
    }

    NSString * string;

    if (![self allDownloaded])
    {
        CGFloat progress;
        if ([self isFolder] && [fDefaults boolForKey: @"DisplayStatusProgressSelected"])
        {
            string = [NSString stringForFilePartialSize: [self haveTotal] fullSize: [self totalSizeSelected]];
            progress = [self progressDone];
        }
        else
        {
            string = [NSString stringForFilePartialSize: [self haveTotal] fullSize: [self size]];
            progress = [self progress];
        }

        string = [string stringByAppendingFormat: @" (%@)", [NSString percentString: progress longDecimals: YES]];
    }
    else
    {
        NSString * downloadString;
        if (![self isComplete]) //only multifile possible
        {
            if ([fDefaults boolForKey: @"DisplayStatusProgressSelected"])
                downloadString = [NSString stringWithFormat: NSLocalizedString(@"%@ selected", "Torrent -> progress string"),
                                    [NSString stringForFileSize: [self haveTotal]]];
            else
            {
                downloadString = [NSString stringForFilePartialSize: [self haveTotal] fullSize: [self size]];
                downloadString = [downloadString stringByAppendingFormat: @" (%@)",
                                    [NSString percentString: [self progress] longDecimals: YES]];
            }
        }
        else
            downloadString = [NSString stringForFileSize: [self size]];

        NSString * uploadString = [NSString stringWithFormat: NSLocalizedString(@"uploaded %@ (Ratio: %@)",
                                    "Torrent -> progress string"), [NSString stringForFileSize: [self uploadedTotal]],
                                    [NSString stringForRatio: [self ratio]]];

        string = [downloadString stringByAppendingFormat: @", %@", uploadString];
    }

    //add time when downloading or seed limit set
    if ([self shouldShowEta])
        string = [string stringByAppendingFormat: @" - %@", [self etaString]];

    return string;
}

- (NSString *) statusString
{
    NSString * string;

    if ([self isAnyErrorOrWarning])
    {
        switch (fStat.error)
        {
            case TR_STAT_LOCAL_ERROR: string = NSLocalizedString(@"Error", "Torrent -> status string"); break;
            case TR_STAT_TRACKER_ERROR: string = NSLocalizedString(@"Tracker returned error", "Torrent -> status string"); break;
            case TR_STAT_TRACKER_WARNING: string = NSLocalizedString(@"Tracker returned warning", "Torrent -> status string"); break;
            default: NSAssert(NO, @"unknown error state");
        }

        NSString * errorString = [self errorMessage];
        if (errorString && ![errorString isEqualToString: @""])
            string = [string stringByAppendingFormat: @": %@", errorString];
    }
    else
    {
        switch (fStat.activity)
        {
            case TR_STATUS_STOPPED:
                if ([self isFinishedSeeding])
                    string = NSLocalizedString(@"Seeding complete", "Torrent -> status string");
                else
                    string = NSLocalizedString(@"Paused", "Torrent -> status string");
                break;

            case TR_STATUS_DOWNLOAD_WAIT:
                string = [NSLocalizedString(@"Waiting to download", "Torrent -> status string") stringByAppendingEllipsis];
                break;

            case TR_STATUS_SEED_WAIT:
                string = [NSLocalizedString(@"Waiting to seed", "Torrent -> status string") stringByAppendingEllipsis];
                break;

            case TR_STATUS_CHECK_WAIT:
                string = [NSLocalizedString(@"Waiting to check existing data", "Torrent -> status string") stringByAppendingEllipsis];
                break;

            case TR_STATUS_CHECK:
                string = [NSString stringWithFormat: @"%@ (%@)",
                            NSLocalizedString(@"Checking existing data", "Torrent -> status string"),
                            [NSString percentString: [self checkingProgress] longDecimals: YES]];
                break;

            case TR_STATUS_DOWNLOAD:
                if ([self totalPeersConnected] != 1)
                    string = [NSString stringWithFormat: NSLocalizedString(@"Downloading from %d of %d peers",
                                                    "Torrent -> status string"), [self peersSendingToUs], [self totalPeersConnected]];
                else
                    string = [NSString stringWithFormat: NSLocalizedString(@"Downloading from %d of 1 peer",
                                                    "Torrent -> status string"), [self peersSendingToUs]];

                const NSInteger webSeedCount = fStat.webseedsSendingToUs;
                if (webSeedCount > 0)
                {
                    NSString * webSeedString;
                    if (webSeedCount == 1)
                        webSeedString = NSLocalizedString(@"web seed", "Torrent -> status string");
                    else
                        webSeedString = [NSString stringWithFormat: NSLocalizedString(@"%d web seeds", "Torrent -> status string"),
                                                                    webSeedCount];

                    string = [string stringByAppendingFormat: @" + %@", webSeedString];
                }

                break;

            case TR_STATUS_SEED:
                if ([self totalPeersConnected] != 1)
                    string = [NSString stringWithFormat: NSLocalizedString(@"Seeding to %d of %d peers", "Torrent -> status string"),
                                                    [self peersGettingFromUs], [self totalPeersConnected]];
                else
                    string = [NSString stringWithFormat: NSLocalizedString(@"Seeding to %d of 1 peer", "Torrent -> status string"),
                                                    [self peersGettingFromUs]];
        }

        if ([self isStalled])
            string = [NSLocalizedString(@"Stalled", "Torrent -> status string") stringByAppendingFormat: @", %@", string];
    }

    //append even if error
    if ([self isActive] && ![self isChecking])
    {
        if (fStat.activity == TR_STATUS_DOWNLOAD)
            string = [string stringByAppendingFormat: @" - %@: %@, %@: %@",
                        NSLocalizedString(@"DL", "Torrent -> status string"), [NSString stringForSpeed: [self downloadRate]],
                        NSLocalizedString(@"UL", "Torrent -> status string"), [NSString stringForSpeed: [self uploadRate]]];
        else
            string = [string stringByAppendingFormat: @" - %@: %@",
                        NSLocalizedString(@"UL", "Torrent -> status string"), [NSString stringForSpeed: [self uploadRate]]];
    }

    return string;
}

- (NSString *) shortStatusString
{
    NSString * string;

    switch (fStat.activity)
    {
        case TR_STATUS_STOPPED:
            if ([self isFinishedSeeding])
                string = NSLocalizedString(@"Seeding complete", "Torrent -> status string");
            else
                string = NSLocalizedString(@"Paused", "Torrent -> status string");
            break;

        case TR_STATUS_DOWNLOAD_WAIT:
            string = [NSLocalizedString(@"Waiting to download", "Torrent -> status string") stringByAppendingEllipsis];
            break;

        case TR_STATUS_SEED_WAIT:
            string = [NSLocalizedString(@"Waiting to seed", "Torrent -> status string") stringByAppendingEllipsis];
            break;

        case TR_STATUS_CHECK_WAIT:
            string = [NSLocalizedString(@"Waiting to check existing data", "Torrent -> status string") stringByAppendingEllipsis];
            break;

        case TR_STATUS_CHECK:
            string = [NSString stringWithFormat: @"%@ (%@)",
                        NSLocalizedString(@"Checking existing data", "Torrent -> status string"),
                        [NSString percentString: [self checkingProgress] longDecimals: YES]];
            break;

        case TR_STATUS_DOWNLOAD:
            string = [NSString stringWithFormat: @"%@: %@, %@: %@",
                            NSLocalizedString(@"DL", "Torrent -> status string"), [NSString stringForSpeed: [self downloadRate]],
                            NSLocalizedString(@"UL", "Torrent -> status string"), [NSString stringForSpeed: [self uploadRate]]];
            break;

        case TR_STATUS_SEED:
            string = [NSString stringWithFormat: @"%@: %@, %@: %@",
                            NSLocalizedString(@"Ratio", "Torrent -> status string"), [NSString stringForRatio: [self ratio]],
                            NSLocalizedString(@"UL", "Torrent -> status string"), [NSString stringForSpeed: [self uploadRate]]];
    }

    return string;
}

- (NSString *) remainingTimeString
{
    if ([self shouldShowEta])
        return [self etaString];
    else
        return [self shortStatusString];
}

- (NSString *) stateString
{
    switch (fStat.activity)
    {
        case TR_STATUS_STOPPED:
        case TR_STATUS_DOWNLOAD_WAIT:
        case TR_STATUS_SEED_WAIT:
        {
            NSString * string = NSLocalizedString(@"Paused", "Torrent -> status string");

            NSString * extra = nil;
            if ([self waitingToStart])
            {
                extra = fStat.activity == TR_STATUS_DOWNLOAD_WAIT
                        ? NSLocalizedString(@"Waiting to download", "Torrent -> status string")
                        : NSLocalizedString(@"Waiting to seed", "Torrent -> status string");
            }
            else if ([self isFinishedSeeding])
                extra = NSLocalizedString(@"Seeding complete", "Torrent -> status string");
            else;

            return extra ? [string stringByAppendingFormat: @" (%@)", extra] : string;
        }

        case TR_STATUS_CHECK_WAIT:
            return [NSLocalizedString(@"Waiting to check existing data", "Torrent -> status string") stringByAppendingEllipsis];

        case TR_STATUS_CHECK:
            return [NSString stringWithFormat: @"%@ (%@)",
                    NSLocalizedString(@"Checking existing data", "Torrent -> status string"),
                    [NSString percentString: [self checkingProgress] longDecimals: YES]];

        case TR_STATUS_DOWNLOAD:
            return NSLocalizedString(@"Downloading", "Torrent -> status string");

        case TR_STATUS_SEED:
            return NSLocalizedString(@"Seeding", "Torrent -> status string");
    }
}

- (NSInteger) totalPeersConnected
{
    return fStat.peersConnected;
}

- (NSInteger) totalPeersTracker
{
    return fStat.peersFrom[TR_PEER_FROM_TRACKER];
}

- (NSInteger) totalPeersIncoming
{
    return fStat.peersFrom[TR_PEER_FROM_INCOMING];
}

- (NSInteger) totalPeersCache
{
    return fStat.peersFrom[TR_PEER_FROM_RESUME];
}

- (NSInteger) totalPeersPex
{
    return fStat.peersFrom[TR_PEER_FROM_PEX];
}

- (NSInteger) totalPeersDHT
{
    return fStat.peersFrom[TR_PEER_FROM_DHT];
}

- (NSInteger) totalPeersLocal
{
    return fStat.peersFrom[TR_PEER_FROM_LPD];
}

- (NSInteger) totalPeersLTEP
{
    return fStat.peersFrom[TR_PEER_FROM_LTEP];
}

- (NSInteger) peersSendingToUs
{
    return fStat.peersSendingToUs;
}

- (NSInteger) peersGettingFromUs
{
    return fStat.peersGettingFromUs;
}

- (CGFloat) downloadRate
{
    return fStat.pieceDownloadSpeed_KBps;
}

- (CGFloat) uploadRate
{
    return fStat.pieceUploadSpeed_KBps;
}

- (CGFloat) totalRate
{
    return [self downloadRate] + [self uploadRate];
}

- (uint64_t) haveVerified
{
    return fStat.haveValid;
}

- (uint64_t) haveTotal
{
    return [self haveVerified] + fStat.haveUnchecked;
}

- (uint64_t) totalSizeSelected
{
    return fStat.sizeWhenDone;
}

- (uint64_t) downloadedTotal
{
    return fStat.downloadedEver;
}

- (uint64_t) uploadedTotal
{
    return fStat.uploadedEver;
}

- (uint64_t) failedHash
{
    return fStat.corruptEver;
}

- (NSInteger) groupValue
{
    return fGroupValue;
}

- (void) setGroupValue: (NSInteger) groupValue determinationType: (TorrentDeterminationType) determinationType
{
    if (groupValue != fGroupValue)
    {
        fGroupValue = groupValue;
        [[NSNotificationCenter defaultCenter] postNotificationName: kTorrentDidChangeGroupNotification object: self];
    }
    fGroupValueDetermination = determinationType;
}

- (NSInteger) groupOrderValue
{
    return [[GroupsController groups] rowValueForIndex: fGroupValue];
}

- (void) checkGroupValueForRemoval: (NSNotification *) notification
{
    if (fGroupValue != -1 && [[notification userInfo][@"Index"] integerValue] == fGroupValue)
        fGroupValue = -1;
}

- (NSArray *) fileList
{
    return fFileList;
}

- (NSArray *) flatFileList
{
    return fFlatFileList;
}

- (NSInteger) fileCount
{
    return fInfo.fileCount;
}

- (void) refreshFileStats: (void (^)(BOOL found)) completion
{
    [self withHandleOnLibThread: ^id (tr_torrent * tor) {
        tr_file_index_t count = 0;
        tr_file_stat * stats = tr_torrentFiles(tor, &count);
        return TRDataOwningBuffer(stats, count * sizeof(tr_file_stat), ^(void * b) { tr_torrentFilesFree(b, count); });
    } completion: ^(BOOL found, NSData * data) {
        if (found)
            self->fFileStatData = data;
        if (completion)
            completion(found);
    }];
}

// NULL until the first fetch lands, or if the index is past what was fetched
- (const tr_file_stat *) fileStatAtIndex: (NSUInteger) index
{
    if (index >= [fFileStatData length] / sizeof(tr_file_stat))
        return NULL;
    return (const tr_file_stat *)[fFileStatData bytes] + index;
}

- (CGFloat) fileProgress: (FileListNode *) node
{
    if ([self fileCount] == 1 || [self isComplete])
        return [self progress];

    // #5501
    if ([node size] == 0)
        return 1.0;

    NSIndexSet * indexSet = [node indexes];
    uint64_t have = 0;
    for (NSUInteger index = [indexSet firstIndex]; index != NSNotFound; index = [indexSet indexGreaterThanIndex: index])
    {
        const tr_file_stat * stat = [self fileStatAtIndex: index];
        if (stat == NULL)
            continue;
        if ([indexSet count] == 1)
            return stat->progress;
        have += stat->bytesCompleted;
    }
    return (CGFloat)have / [node size];
}

- (BOOL) canChangeDownloadCheckForFiles: (NSIndexSet *) indexSet
{
    if ([self fileCount] == 1 || [self isComplete])
        return NO;

    for (NSUInteger index = [indexSet firstIndex]; index != NSNotFound; index = [indexSet indexGreaterThanIndex: index])
    {
        const tr_file_stat * stat = [self fileStatAtIndex: index];
        if (stat == NULL || stat->progress < 1.0) // unknown counts as changeable
            return YES;
    }
    return NO;
}

- (BOOL) canChangeDownloadCheckForFile: (NSUInteger) index
{
    NSAssert2((NSInteger)index < [self fileCount], @"Index %ld is greater than file count %ld", index, [self fileCount]);

    return [self canChangeDownloadCheckForFiles: [NSIndexSet indexSetWithIndex: index]];
}


- (NSInteger) checkForFiles: (NSIndexSet *) indexSet
{
    BOOL onState = NO, offState = NO;
    for (NSUInteger index = [indexSet firstIndex]; index != NSNotFound; index = [indexSet indexGreaterThanIndex: index])
    {
        if (!fInfo.files[index].dnd || ![self canChangeDownloadCheckForFile: index])
            onState = YES;
        else
            offState = YES;

        if (onState && offState)
            return NSMixedState;
    }
    return onState ? NSOnState : NSOffState;
}

- (void) setFileCheckState: (NSInteger) state forIndexes: (NSIndexSet *) indexSet
{
    NSUInteger count = [indexSet count];
    tr_file_index_t * files = malloc(count * sizeof(tr_file_index_t));
    for (NSUInteger index = [indexSet firstIndex], i = 0; index != NSNotFound; index = [indexSet indexGreaterThanIndex: index], i++)
        files[i] = index;

    tr_torrentSetFileDLs(fHandle, files, count, state != NSOffState);
    free(files);

    [self update];
    [self refreshMetaInfo];
    [[NSNotificationCenter defaultCenter] postNotificationName: @"TorrentFileCheckChange" object: self];
}

- (void) setFilePriority: (tr_priority_t) priority forIndexes: (NSIndexSet *) indexSet
{
    const NSUInteger count = [indexSet count];
    tr_file_index_t * files = tr_malloc(count * sizeof(tr_file_index_t));
    for (NSUInteger index = [indexSet firstIndex], i = 0; index != NSNotFound; index = [indexSet indexGreaterThanIndex: index], i++)
        files[i] = index;

    tr_torrentSetFilePriorities(fHandle, files, count, priority);
    [self refreshMetaInfo];
    tr_free(files);
}

- (BOOL) hasFilePriority: (tr_priority_t) priority forIndexes: (NSIndexSet *) indexSet
{
    for (NSUInteger index = [indexSet firstIndex]; index != NSNotFound; index = [indexSet indexGreaterThanIndex: index])
        if (priority == fInfo.files[index].priority && [self canChangeDownloadCheckForFile: index])
            return YES;
    return NO;
}

- (NSSet *) filePrioritiesForIndexes: (NSIndexSet *) indexSet
{
    BOOL low = NO, normal = NO, high = NO;
    NSMutableSet * priorities = [NSMutableSet setWithCapacity: MIN([indexSet count], 3u)];

    for (NSUInteger index = [indexSet firstIndex]; index != NSNotFound; index = [indexSet indexGreaterThanIndex: index])
    {
        if (![self canChangeDownloadCheckForFile: index])
            continue;

        const tr_priority_t priority = fInfo.files[index].priority;
        switch (priority)
        {
            case TR_PRI_LOW:
                if (low)
                    continue;
                low = YES;
                break;
            case TR_PRI_NORMAL:
                if (normal)
                    continue;
                normal = YES;
                break;
            case TR_PRI_HIGH:
                if (high)
                    continue;
                high = YES;
                break;
            default:
                NSAssert2(NO, @"Unknown priority %d for file index %ld", priority, index);
        }

        [priorities addObject: @(priority)];
        if (low && normal && high)
            break;
    }
    return priorities;
}

- (NSDate *) dateAdded
{
    const time_t date = fStat.addedDate;
    return [NSDate dateWithTimeIntervalSince1970: date];
}

- (NSDate *) dateCompleted
{
    const time_t date = fStat.doneDate;
    return date != 0 ? [NSDate dateWithTimeIntervalSince1970: date] : nil;
}

- (NSDate *) dateActivity
{
    const time_t date = fStat.activityDate;
    return date != 0 ? [NSDate dateWithTimeIntervalSince1970: date] : nil;
}

- (NSDate *) dateActivityOrAdd
{
    NSDate * date = [self dateActivity];
    return date ? date : [self dateAdded];
}

- (NSInteger) secondsDownloading
{
    return fStat.secondsDownloading;
}

- (NSInteger) secondsSeeding
{
    return fStat.secondsSeeding;
}

- (NSInteger) stalledMinutes
{
    if (fStat.idleSecs == -1)
        return -1;

    return fStat.idleSecs / 60;
}

- (BOOL) isStalled
{
    return fStat.isStalled;
}

- (void) updateTimeMachineExclude
{
    [self setTimeMachineExclude: ![self allDownloaded]];
}

- (NSInteger) stateSortKey
{
    if (![self isActive]) //paused
    {
        if ([self waitingToStart])
            return 1;
        else
            return 0;
    }
    else if ([self isSeeding]) //seeding
        return 10;
    else //downloading
        return 20;
}

- (NSString *) trackerSortKey
{
   return fTrackerSortKey;
}

- (NSURL *) previewItemURL
{
    NSString * location = [self dataLocation];
    return location ? [NSURL fileURLWithPath: location] : nil;
}

+ (Torrent *) torrentForId: (int) torrentId
{
    NSAssert([NSThread isMainThread], @"torrentForId: must be called on the main thread");
    return [liveTorrents() objectForKey: @(torrentId)];
}

- (void) refreshMetaInfo
{
    if (!fHandle) {
        return;
    }
    tr_info fresh;
    tr_torrentMetaInfoCopy(fHandle, &fresh);
    tr_metainfoFree(&fInfo); // safe on the zero-filled struct from alloc
    fInfo = fresh;

    fTrackerSortKey = [self computeTrackerSortKey];
}

- (void) reloadAfterExternalRename
{
    [self refreshMetaInfo];
    if (![self isMagnet])
        [self createFileList];
    fIcon = nil;
}

- (NSData *) piecesBarAmounts
{
    return fPiecesBarAmounts;
}

- (void) clearPiecesBarAmounts {
    fPiecesBarAmounts = nil;
}


+ (TRLibRequest *) statsRequestForTorrents: (NSArray *) torrents completion: (void (^)(BOOL filterInputsChanged)) completion
{
    const NSUInteger n = [torrents count];
    if (n == 0)
        return nil;

    const uint64_t reqSeq = ++gStatSeq;
    tr_session * const session = ((Torrent *)torrents[0])->fSession;
    NSData * const idData = TRIdDataForTorrents(torrents);

    return [[TRLibRequest alloc] initWithWork: ^id {
        tr_stat * stats = tr_torrentStatBatchById(session, [idData bytes], (int)n);
        return TRDataOwningBuffer(stats, n * sizeof(tr_stat), ^(void * b) { tr_free(b); });
    } apply: ^(NSData * statData) {
        const tr_stat * stats = [statData bytes];
        BOOL changed = NO;
        for (NSUInteger i = 0; stats != NULL && i < n; i++)
        {
            if (stats[i].id == -1)
                continue;

            Torrent * torrent = [Torrent torrentForId: stats[i].id];
            if (!torrent || torrent->fStatSeq > reqSeq)
                continue;

            changed |= [torrent applyStat: &stats[i]];
        }
        completion(changed);
    }];
}


// nil if there's nothing to do (no non-magnet torrents)
+ (TRLibRequest *) piecesBarRequestForTorrents: (NSArray *) torrents
{
    NSMutableData * idBuffer = [NSMutableData dataWithCapacity: [torrents count] * sizeof(int)];
    NSMutableData * sizeBuffer = [NSMutableData dataWithCapacity: [torrents count] * sizeof(int)];
    tr_session * session = NULL;

    for (Torrent * torrent in torrents)
    {
        if ([torrent isMagnet])
            continue;
        const int torrentId = [torrent torrentId];
        const int size = (int)MIN([torrent pieceCount], kPiecesBarMaxPieces);
        [idBuffer appendBytes: &torrentId length: sizeof(int)];
        [sizeBuffer appendBytes: &size length: sizeof(int)];
        session = torrent->fSession;
    }

    const int n = (int)([idBuffer length] / sizeof(int));
    if (n == 0)
        return nil;
    // not mutated past this point, so safe to avoid copy
    NSData * const idData = idBuffer;
    NSData * const sizeData = sizeBuffer;

    return [[TRLibRequest alloc] initWithWork: ^id {
        tr_amount_finished * results = tr_torrentAmountFinishedBatchById(session, [idData bytes], [sizeData bytes], n);
        return TRDataOwningBuffer(results, n * sizeof(tr_amount_finished), ^(void * b) { tr_free(b); });
    } apply: ^(NSData * data) {
        const tr_amount_finished * results = [data bytes];
        for (int i = 0; results != NULL && i < n; i++)
        {
            if (results[i].id == -1)
                continue;
            Torrent * torrent = [Torrent torrentForId: results[i].id]; // nil if removed meanwhile
            if (!torrent)
                continue;
            torrent->fPiecesBarAmounts = [NSData dataWithBytes: results[i].amounts
                                                        length: results[i].count * sizeof(float)];
        }
    }];
}

@end

@implementation Torrent (Private)

- (id) initWithPath: (NSString *) path hash: (NSString *) hashString torrentStruct: (tr_torrent *) torrentStruct
        magnetAddress: (NSString *) magnetAddress lib: (tr_session *) lib
        groupValue: (NSNumber *) groupValue
        removeWhenFinishSeeding: (NSNumber *) removeWhenFinishSeeding
        downloadFolder: (NSString *) downloadFolder
        legacyIncompleteFolder: (NSString *) incompleteFolder
{
    if (!(self = [super init]))
        return nil;

    fDefaults = [NSUserDefaults standardUserDefaults];
    fSession = lib;
    if (torrentStruct)
        fHandle = torrentStruct;
    else
    {
        //set libtransmission settings for initialization
        tr_ctor * ctor = tr_ctorNew(lib);

        tr_ctorSetPaused(ctor, TR_FORCE, YES);
        if (downloadFolder)
            tr_ctorSetDownloadDir(ctor, TR_FORCE, [downloadFolder UTF8String]);
        if (incompleteFolder)
            tr_ctorSetIncompleteDir(ctor, [incompleteFolder UTF8String]);

        tr_parse_result result = TR_PARSE_ERR;
        if (path)
            result = tr_ctorSetMetainfoFromFile(ctor, [path UTF8String]);

        if (result != TR_PARSE_OK && magnetAddress)
            result = tr_ctorSetMetainfoFromMagnetLink(ctor, [magnetAddress UTF8String]);

        //backup - shouldn't be needed after upgrade to 1.70
        if (result != TR_PARSE_OK && hashString)
            result = tr_ctorSetMetainfoFromHash(ctor, [hashString UTF8String]);

        if (result == TR_PARSE_OK)
            fHandle = tr_torrentNew(ctor, NULL, NULL);

        tr_ctorFree(ctor);

        if (!fHandle)
        {
            return nil;
        }
    }

    [self refreshMetaInfo];

    fTorrentId = tr_torrentId(fHandle);
    [liveTorrents() setObject: self forKey: @(fTorrentId)];

    tr_torrentSetQueueStartCallback(fHandle, startQueueCallback, NULL);
    tr_torrentSetCompletenessCallback(fHandle, completenessChangeCallback, NULL);
    tr_torrentSetRatioLimitHitCallback(fHandle, ratioLimitHitCallback,NULL);
    tr_torrentSetIdleLimitHitCallback(fHandle, idleLimitHitCallback, NULL);
    tr_torrentSetMetadataCallback(fHandle, metadataCallback, NULL);

    fHashString = [[NSString alloc] initWithUTF8String: fInfo.hashString];

    fResumeOnWake = NO;

    //don't do after this point - it messes with auto-group functionality
    if (![self isMagnet])
        [self createFileList];

    fDownloadFolderDetermination = TorrentDeterminationAutomatic;

    if (groupValue)
    {
        fGroupValueDetermination = TorrentDeterminationUserSpecified;
        fGroupValue = [groupValue intValue];
    }
    else
    {
        fGroupValueDetermination = TorrentDeterminationAutomatic;
        fGroupValue = [[GroupsController groups] groupIndexForTorrent: self];
    }

    fRemoveWhenFinishSeeding = removeWhenFinishSeeding ? [removeWhenFinishSeeding boolValue] : [fDefaults boolForKey: @"RemoveWhenFinishSeeding"];

    [[NSNotificationCenter defaultCenter] addObserver: self selector: @selector(checkGroupValueForRemoval:)
        name: @"GroupValueRemoved" object: nil];

    fTimeMachineExcludeInitialized = NO;
    [self update];

    return self;
}

- (void) createFileList
{
    NSAssert(![self isMagnet], @"Cannot create a file list until the torrent is demagnetized");

    if ([self isFolder])
    {
        const NSInteger count = [self fileCount];
        NSMutableArray * flatFileList = [NSMutableArray arrayWithCapacity: count];

        FileListNode * tempNode = nil;

        for (NSInteger i = 0; i < count; i++)
        {
            tr_file * file = &fInfo.files[i];

            NSString * fullPath = @(file->name);
            NSArray * pathComponents = [fullPath pathComponents];

            if (!tempNode)
                tempNode = [[FileListNode alloc] initWithFolderName:pathComponents[0] path:@"" torrent:self];

            [self insertPathForComponents: pathComponents withComponentIndex: 1 forParent: tempNode fileSize: file->length index: i flatList: flatFileList];
        }

        [self sortFileList: [tempNode children]];
        [self sortFileList: flatFileList];

        fFileList = [[NSArray alloc] initWithArray: [tempNode children]];
        fFlatFileList = [[NSArray alloc] initWithArray: flatFileList];
    }
    else
    {
        FileListNode * node = [[FileListNode alloc] initWithFileName: [self name] path: @"" size: [self size] index: 0 torrent: self];
        fFileList = @[node];
        fFlatFileList = fFileList;
    }
}

- (void) insertPathForComponents: (NSArray *) components withComponentIndex: (NSUInteger) componentIndex forParent: (FileListNode *) parent fileSize: (uint64_t) size
    index: (NSInteger) index flatList: (NSMutableArray *) flatFileList
{
    NSParameterAssert([components count] > 0);
    NSParameterAssert(componentIndex < [components count]);

    NSString * name = components[componentIndex];
    const BOOL isFolder = componentIndex < ([components count]-1);

    //determine if folder node already exists
    __block FileListNode * node = nil;
    if (isFolder)
    {
        [[parent children] enumerateObjectsWithOptions: NSEnumerationConcurrent usingBlock: ^(FileListNode * searchNode, NSUInteger idx, BOOL * stop) {
            if ([[searchNode name] isEqualToString: name] && [searchNode isFolder])
            {
                node = searchNode;
                *stop = YES;
            }
        }];
    }

    //create new folder or file if it doesn't already exist
    if (!node)
    {
        NSString * path = [[parent path] stringByAppendingPathComponent: [parent name]];
        if (isFolder)
            node = [[FileListNode alloc] initWithFolderName: name path: path torrent: self];
        else
        {
            node = [[FileListNode alloc] initWithFileName: name path: path size: size index: index torrent: self];
            [flatFileList addObject: node];
        }

        [parent insertChild: node];
    }

    if (isFolder)
    {
        [node insertIndex: index withSize: size];

        [self insertPathForComponents: components withComponentIndex: (componentIndex+1) forParent: node fileSize: size index: index flatList: flatFileList];
    }
}

- (void) sortFileList: (NSMutableArray *) fileNodes
{
    NSSortDescriptor * descriptor = [NSSortDescriptor sortDescriptorWithKey: @"name" ascending: YES selector: @selector(localizedStandardCompare:)];
    [fileNodes sortUsingDescriptors: @[descriptor]];

    [fileNodes enumerateObjectsWithOptions: NSEnumerationConcurrent usingBlock: ^(FileListNode * node, NSUInteger idx, BOOL * stop) {
        if ([node isFolder])
            [self sortFileList: [node children]];
    }];
}

- (void) startQueue
{
    if (fHandle == NULL) return;
    [self update];
    [[NSNotificationCenter defaultCenter] postNotificationName: @"UpdateQueue" object: self];
}

- (void) completenessChange: (tr_completeness) status wasRunning: (BOOL) wasRunning
{
    if (fHandle == NULL) return;
    [self update]; // below notification posts are synchronous (equivalent to dispatch_sync),
                   // ensure state is updated before
    switch (status)
    {
        case TR_SEED:
        case TR_PARTIAL_SEED:
        {
            NSDictionary * statusInfo = @{ @"Status" : @(status), @"WasRunning" : @(wasRunning) };
            [[NSNotificationCenter defaultCenter] postNotificationName: @"TorrentFinishedDownloading" object: self userInfo: statusInfo];

            //quarantine the finished data
            NSString * dataLocation = [[self currentDirectory] stringByAppendingPathComponent: [self name]];
            NSDictionary * quarantineProperties = @{ (NSString *)kLSQuarantineTypeKey : (NSString *)kLSQuarantineTypeOtherDownload };
#if defined(__MAC_10_10) && __MAC_OS_X_VERSION_MAX_ALLOWED >= __MAC_10_10
            if ([NSApp isOnYosemiteOrBetter])
            {
                NSURL * dataLocationUrl = [NSURL fileURLWithPath: dataLocation];
                NSError * error = nil;
                if (![dataLocationUrl setResourceValue: quarantineProperties forKey: NSURLQuarantinePropertiesKey error: &error])
                    NSLog(@"Failed to quarantine %@: %@", dataLocation, [error description]);
            }
            else
#endif
            {
                NSString * dataLocation = [[self currentDirectory] stringByAppendingPathComponent: [self name]];
                FSRef ref;
                if (FSPathMakeRef((const UInt8 *)[dataLocation UTF8String], &ref, NULL) == noErr)
                {
                    if (LSSetItemAttribute(&ref, kLSRolesAll, kLSItemQuarantineProperties, (__bridge CFTypeRef)(quarantineProperties)) != noErr)
                        NSLog(@"Failed to quarantine: %@", dataLocation);
                }
                else
                    NSLog(@"Could not find file to quarantine: %@", dataLocation);
            }
            break;
        }
        case TR_LEECH:
            [[NSNotificationCenter defaultCenter] postNotificationName: @"TorrentRestartedDownloading" object: self];
            break;
    }
    [self updateTimeMachineExclude];
}

- (void) ratioLimitHit
{
    if (fHandle == NULL) return;
    [self update];
    [[NSNotificationCenter defaultCenter] postNotificationName: @"TorrentFinishedSeeding" object: self];
}

- (void) idleLimitHit
{
    if (fHandle == NULL) return;
    [self update];
    [[NSNotificationCenter defaultCenter] postNotificationName: @"TorrentFinishedSeeding" object: self];
}

- (void) metadataRetrieved
{
    if (fHandle == NULL) return;
    [self update];
    [self refreshMetaInfo];
    [self createFileList];

    /* If the torrent is in no group, or the group was automatically determined based on criteria evaluated
     * before we had metadata for this torrent, redetermine the group
     */
    if ((fGroupValueDetermination == TorrentDeterminationAutomatic) || ([self groupValue] == -1))
        [self setGroupValue: [[GroupsController groups] groupIndexForTorrent: self] determinationType: TorrentDeterminationAutomatic];

    //change the location if the group calls for it and it's either not already set or was set automatically before
    if (((fDownloadFolderDetermination == TorrentDeterminationAutomatic) || ![self currentDirectory]) &&
        [[GroupsController groups] usesCustomDownloadLocationForIndex: [self groupValue]])
    {
        NSString *location = [[GroupsController groups] customDownloadLocationForIndex: [self groupValue]];
        [self changeDownloadFolderBeforeUsing: location determinationType:TorrentDeterminationAutomatic];
    }

    [[NSNotificationCenter defaultCenter] postNotificationName: @"ResetInspector" object: self userInfo: @{ @"Torrent" : self }];
}

- (void)renameFinished: (BOOL) success nodes: (NSArray *) nodes completionHandler: (void (^)(BOOL)) completionHandler oldPath: (NSString *) oldPath newName: (NSString *) newName
{
    NSParameterAssert(completionHandler != nil);
    NSParameterAssert(oldPath != nil);
    NSParameterAssert(newName != nil);

    NSString * path = [oldPath stringByDeletingLastPathComponent];

    if (success)
    {
        [self refreshMetaInfo];
        NSString * oldName = [oldPath lastPathComponent];
        void (^__block __weak weakUpdateNodeAndChildrenForRename)(FileListNode *);
        void (^updateNodeAndChildrenForRename)(FileListNode *);
        weakUpdateNodeAndChildrenForRename = updateNodeAndChildrenForRename = ^(FileListNode * node) {
            [node updateFromOldName: oldName toNewName: newName inPath: path];

            if ([node isFolder]) {
                [[node children] enumerateObjectsWithOptions: NSEnumerationConcurrent usingBlock: ^(FileListNode * childNode, NSUInteger idx, BOOL * stop) {
                    weakUpdateNodeAndChildrenForRename(childNode);
                }];
            }
        };

        if (!nodes)
            nodes = fFlatFileList;
        [nodes enumerateObjectsWithOptions: NSEnumerationConcurrent usingBlock: ^(FileListNode * node, NSUInteger idx, BOOL *stop) {
            updateNodeAndChildrenForRename(node);
        }];

        //resort lists
        NSMutableArray * fileList = [fFileList mutableCopy];
        [self sortFileList: fileList];
        fFileList = fileList;

        NSMutableArray * flatFileList = [fFlatFileList mutableCopy];
        [self sortFileList: flatFileList];
        fFlatFileList = flatFileList;

        fIcon = nil;
    }
    else
        NSLog(@"Error renaming %@ to %@", oldPath, [path stringByAppendingPathComponent: newName]);

    completionHandler(success);
}

- (BOOL) shouldShowEta
{
    if (fStat.activity == TR_STATUS_DOWNLOAD)
        return YES;
    else if ([self isSeeding])
    {
        // tr_torrentStatUnlocked sets eta to TR_ETA_NOT_AVAIL when no seed ratio applies,
        // so we can infer tr_torrentGetSeedRatio() without acquiring lock
        if (fStat.eta != TR_ETA_NOT_AVAIL)
            return YES;

        //idle: show only if remaining time is less than cap
        if (fStat.etaIdle != TR_ETA_NOT_AVAIL && fStat.etaIdle < ETA_IDLE_DISPLAY_SEC)
            return YES;
    }

    return NO;
}

- (NSString *) computeTrackerSortKey {
    NSString * best = nil;
    for (unsigned int i = 0; i < fInfo.trackerCount; i++)
    {
        const char * announceC = fInfo.trackers[i].announce;
        if (announceC == NULL)
            continue;
        NSString * announce = [NSString stringWithUTF8String: announceC];
        if (announce == nil) // invalid UTF-8
            continue;
        NSString * host = [[NSURL URLWithString: announce] host] ?: announce;
        if (!best || [host localizedCaseInsensitiveCompare: best] == NSOrderedAscending)
            best = host;
    }
    return best ?: @"";
}

- (NSString *) etaString
{
    NSInteger eta;
    BOOL fromIdle;
    //don't check for both, since if there's a regular ETA, the torrent isn't idle so it's meaningless
    if (fStat.eta != TR_ETA_NOT_AVAIL && fStat.eta != TR_ETA_UNKNOWN)
    {
        eta = fStat.eta;
        fromIdle = NO;
    }
    else if (fStat.etaIdle != TR_ETA_NOT_AVAIL && fStat.etaIdle < ETA_IDLE_DISPLAY_SEC)
    {
        eta = fStat.etaIdle;
        fromIdle = YES;
    }
    else
        return NSLocalizedString(@"remaining time unknown", "Torrent -> eta string");

    NSString * idleString;

#if defined(__MAC_10_10) && __MAC_OS_X_VERSION_MAX_ALLOWED >= __MAC_10_10
    if ([NSApp isOnYosemiteOrBetter]) {
        static NSDateComponentsFormatter *formatter;
        static dispatch_once_t onceToken;
        dispatch_once(&onceToken, ^{
            formatter = [NSDateComponentsFormatter new];
            formatter.unitsStyle = NSDateComponentsFormatterUnitsStyleShort;
            formatter.maximumUnitCount = 2;
            formatter.collapsesLargestUnit = YES;
            formatter.includesTimeRemainingPhrase = YES;
        });

        idleString = [formatter stringFromTimeInterval: eta];
    }
    else
#endif
    {
        idleString = [NSString timeString: eta includesTimeRemainingPhrase: YES showSeconds: YES maxFields: 2];
    }

    if (fromIdle) {
        idleString = [idleString stringByAppendingFormat: @" (%@)", NSLocalizedString(@"inactive", "Torrent -> eta string")];
    }

    return idleString;
}

- (void) setTimeMachineExclude: (BOOL) exclude
{
    NSString * path;
    if ((path = [self dataLocation]))
    {
        CSBackupSetItemExcluded((__bridge CFURLRef)[NSURL fileURLWithPath: path], exclude, false);
        fTimeMachineExcludeInitialized = YES;
    }
}


- (BOOL) applyStat: (const tr_stat *) stat
{
    const BOOL hadStat = fStatValid;
    const tr_torrent_activity oldActivity = fStat.activity;
    const BOOL wasStalled = fStat.isStalled;

    fStat = *stat;
    fStatValid = YES;

    //when the torrent is first loaded, update the time machine exclusion
    if (!fTimeMachineExcludeInitialized)
    {
        const uint64_t haveTotal = [self haveTotal];
        // throttle retries to only when new data written
        if (haveTotal > 0 && haveTotal != fTimeMachineExcludeLastHaveTotal)
        {
            fTimeMachineExcludeLastHaveTotal = haveTotal;
            [self updateTimeMachineExclude];
        }
    }
    // return true if changed
    return hadStat && (oldActivity != fStat.activity || wasStalled != fStat.isStalled);
}


- (NSArray *) peerDictsFromStats: (const tr_peer_stat *) peers count: (int) totalPeers
{
    NSMutableArray * peerDicts = [NSMutableArray arrayWithCapacity: totalPeers];
    for (int i = 0; i < totalPeers; i++)
    {
        const tr_peer_stat * peer = &peers[i];
        NSMutableDictionary * dict = [NSMutableDictionary dictionaryWithCapacity: 12];

        dict[@"Name"] = [self name];
        dict[@"From"] = @(peer->from);
        dict[@"IP"] = @(peer->addr);
        dict[@"Port"] = @(peer->port);
        dict[@"Progress"] = @(peer->progress);
        dict[@"UploadOnly"] = @(peer->isUploadOnly);
        dict[@"Encryption"] = @(peer->isEncrypted);
        dict[@"uTP"] = @(peer->isUTP);
        dict[@"Client"] = @(peer->client);
        dict[@"Flags"] = @(peer->flagStr);

        if (peer->isUploadingTo)
            dict[@"UL To Rate"] = @(peer->rateToPeer_KBps);
        if (peer->isDownloadingFrom)
            dict[@"DL From Rate"] = @(peer->rateToClient_KBps);

        [peerDicts addObject: dict];
    }
    return peerDicts;
}

- (NSArray *) webSeedDictsFromSpeeds: (const double *) dlSpeeds count: (int) size
{
    if (dlSpeeds == NULL)
        return @[];
    // fInfo might be stale metadata, so always compare to min.
    size = MIN((int)fInfo.webseedCount, size);
    NSMutableArray * webSeeds = [NSMutableArray arrayWithCapacity: size];
    for (NSInteger i = 0; i < size; i++)
    {
        NSMutableDictionary * dict = [NSMutableDictionary dictionaryWithCapacity: 3];

        dict[@"Name"] = [self name];
        dict[@"Address"] = @(fInfo.webseeds[i]);

        if (dlSpeeds[i] != -1.0)
            dict[@"DL From Rate"] = @(dlSpeeds[i]);

        [webSeeds addObject: dict];
    }
    return webSeeds;
}

- (void) withHandleOnLibThread: (id (^)(tr_torrent * tor)) work
                    completion: (void (^)(BOOL found, id result)) completion
{
    NSAssert([NSThread isMainThread], @"withHandleOnLibThread: must be called on the main thread");

    tr_session * const session = fSession;
    const int torrentId = fTorrentId;

    TRRunOnLibThread(session, ^id {
        tr_torrent * tor = tr_torrentFindLiveFromId(session, torrentId);
        if (tor == NULL)
            return nil;
        return work(tor) ?: [NSNull null]; // distinguish "not found" apart from "work returned nil"
    }, ^(id result) {
        if (result == nil)
            completion(NO, nil);
        else
            completion(YES, result == [NSNull null] ? nil : result);
    });
}

@end
