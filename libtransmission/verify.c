/*
 * This file Copyright (C) 2007-2014 Mnemosyne LLC
 *
 * It may be used under the GNU GPL versions 2 or 3
 * or any future license endorsed by Mnemosyne LLC.
 *
 */

#include <string.h> /* memcmp() */
#include <stdlib.h> /* free() */

#ifdef __APPLE__
#include <sys/resource.h> /* setiopolicy_np() */
#endif

#ifndef _WIN32
#include <unistd.h> /* sysconf() */
#endif

#include "transmission.h"
#include "completion.h"
#include "crypto-utils.h"
#include "file.h"
#include "list.h"
#include "log.h"
#include "platform.h" /* tr_lock() */
#include "torrent.h"
#include "tr-assert.h"
#include "utils.h" /* tr_valloc(), tr_free() */
#include "verify.h"

/***
****
***/

/*
 On Linux FADV_SEQUENTIAL only resizes read-ahead buffer but never issues IO
 so we need to manually issue a read hint with POSIX_FADV_WILLNEED.
 Windows/osx prefetch automatically, and explicitly hinting would
 suppress the kernel's own read-ahead behavior.
*/
#ifdef HAVE_POSIX_FADVISE
#define TR_VERIFY_EXPLICIT_PREFETCH 1
#else
#define TR_VERIFY_EXPLICIT_PREFETCH 0
#endif

/*
 Kernel read-ahead never crosses file boundaries, so each new file would start
 with a cold synchronous read. Near EOF we pre-open the next file and hint its
 head. On Linux this just extends the explicit lookahead across the boundary.
 On osx continual explicit hints stop kernel-managed read-ahead for that file,
 so only the first few MB of new files are hinted (see below).
*/
#if defined(HAVE_POSIX_FADVISE) || defined(__APPLE__)
#define TR_VERIFY_NEXT_FILE_PREFETCH 1
#else
#define TR_VERIFY_NEXT_FILE_PREFETCH 0
#endif

/* How far ahead of the read head to keep the page cache populated. Deliberately
   independent of the read buffer: reads are capped by the piece size, but the
   lookahead doesn't have to be. */
static size_t const verifyPrefetchLen = 4 * 1024 * 1024;

static size_t verifyPageSize(void)
{
    static size_t pageSize = 0;
    if (pageSize == 0)
    {
#if defined(_SC_PAGESIZE)
        long const result = sysconf(_SC_PAGESIZE);
        pageSize = result > 0 ? (size_t)result : 4096;
#else
        pageSize = 4096;
#endif
    }
    return pageSize;
}

struct verify_result
{
    tr_piece_index_t piece;
    bool has;
};

static tr_lock* getVerifyLock(void)
{
    static tr_lock* lock = NULL;

    if (lock == NULL)
    {
        lock = tr_lockNew();
    }

    return lock;
}

#define VERIFY_MAX_FAILED_PIECE_LOGS 10

/* Caller holds the session lock. Safe to call at any time; does nothing if nothing is pending. */
void tr_verifyApplyPending(tr_torrent* tor)
{
    tr_lock* const lock = getVerifyLock();

    tr_lockLock(lock);
    struct verify_result* const items = tor->verifyPending;
    size_t const count = tor->verifyPendingCount;
    time_t const checkedAt = tor->verifyPendingCheckedAt;
    tor->verifyPending = NULL;
    tor->verifyPendingCount = 0;
    tor->verifyPendingAlloc = 0;
    tor->verifyDrainPosted = false;
    tr_lockUnlock(lock);

    bool changed = false;

    for (size_t i = 0; i < count; ++i)
    {
        tr_piece_index_t const p = items[i].piece;
        bool const has = items[i].has;
        bool const had = tr_torrentPieceIsComplete(tor, p);

        if (has || had)
            tr_torrentSetHasPiece(tor, p, has);

        if (has != had)
        {
            changed = true;
            ++tor->verifyChangedPieces;
            if (had) { /* was complete, now fails */
                uint32_t const n = ++tor->verifyFailedPieces;
                if (n <= VERIFY_MAX_FAILED_PIECE_LOGS)
                    tr_logAddTorInfo(tor, "Torrent piece #%" PRIu32 " failed verification (was complete)", p);
                else if (n == VERIFY_MAX_FAILED_PIECE_LOGS + 1)
                    tr_logAddTorInfo(tor, "More than %d pieces failed verification. Suppressing logs.", VERIFY_MAX_FAILED_PIECE_LOGS);
            }
        }

        /* Oldest hash time in the batch. Erring early only causes extra rechecks later. */
        tor->info.pieces[p].timeChecked = checkedAt;
    }

    if (count > 0)
        tor->anyDate = tr_time();

    if (changed)
        tr_torrentSetDirty(tor);

    tr_free(items);
}

struct verify_drain_data
{
    tr_session* session;
    int torrentId;
};

static void verifyDrainEvent(void* vdata)
{
    struct verify_drain_data* const data = vdata;

    tr_sessionLock(data->session);
    tr_torrent* const tor = tr_torrentFindFromId(data->session, data->torrentId);
    if (tor != NULL)
        tr_verifyApplyPending(tor);
    tr_sessionUnlock(data->session);

    tr_free(data);
}

 /* hand results to the event thread every 2 s */
#define VERIFY_DRAIN_INTERVAL_SEC 2
#define VERIFY_PENDING_INITIAL_ALLOC 1024

static void verifyPostResult(tr_torrent* tor, tr_piece_index_t piece, bool has)
{
    tr_lock* const lock = getVerifyLock();
    time_t const now = tr_time();
    bool post = false;

    tr_lockLock(lock);

    if (tor->verifyPendingCount == 0)
    {
        tor->verifyPendingCheckedAt = now;
    }

    if (tor->verifyPendingCount == tor->verifyPendingAlloc)
    {
        tor->verifyPendingAlloc = MAX(VERIFY_PENDING_INITIAL_ALLOC, tor->verifyPendingAlloc * 2);
        tor->verifyPending = tr_renew(struct verify_result, tor->verifyPending, tor->verifyPendingAlloc);
    }

    tor->verifyPending[tor->verifyPendingCount].piece = piece;
    tor->verifyPending[tor->verifyPendingCount].has = has;
    tor->verifyPendingCount++;
    time_t const ageSec = now - tor->verifyPendingCheckedAt;

    /* Normally at most one queued drain event. tr_verifyApplyPending() from another
    * path can clear the flag while one is still queued, but extra event is harmless. 
    * Must compare with ageSec < 0 since this is wall clock time which can go backwards */
    if (!tor->verifyDrainPosted && (ageSec >= VERIFY_DRAIN_INTERVAL_SEC || ageSec < 0))
    {
        tor->verifyDrainPosted = true;
        post = true;
    }

    tr_lockUnlock(lock);

    if (post)
    {
        struct verify_drain_data* const data = tr_new(struct verify_drain_data, 1);
        data->session = tor->session;
        data->torrentId = tor->uniqueId;
        tr_runInEventThread(tor->session, verifyDrainEvent, data);
    }
}

#if TR_VERIFY_EXPLICIT_PREFETCH
static void verifyAdviseWillNeed(tr_sys_file_t fd, uint64_t offset, uint64_t len)
{
    /* Linux clamps each WILLNEED to ~max(io_pages, ra_pages); issue in small steps. */
    uint64_t const step = 128 * 1024;
    while (len > 0)
    {
        uint64_t const n = MIN(len, step);
        tr_sys_file_advise(fd, offset, n, TR_SYS_FILE_ADVICE_WILL_NEED, NULL);
        offset += n;
        len -= n;
    }
}
#endif

/**
 * Keep at most `distance` bytes prefetched ahead of `from`. Prefetched offset is written into 
 * prefetchedTo and ensures monotonically increasing prefetch indices.
 */
static void verifyPrefetch(tr_sys_file_t fd, uint64_t* prefetchedTo, uint64_t from, uint64_t fileLength, size_t distance)
{
#if TR_VERIFY_EXPLICIT_PREFETCH
    uint64_t target;
    // Sanity check against uninitialized prefetchedTo
    if (*prefetchedTo < from)
    {
        *prefetchedTo = from;
    }
    target = MIN(fileLength, from + (uint64_t)distance);
    // Add a bit of hysteresis, ensuring that small files are always fully prefetched
    if (target > *prefetchedTo &&
        (target - *prefetchedTo >= (uint64_t)distance / 4 || target == fileLength))
    {
        verifyAdviseWillNeed(fd, *prefetchedTo, target - *prefetchedTo);
        *prefetchedTo = target;
    }
#else
    (void)fd;
    (void)prefetchedTo;
    (void)from;
    (void)fileLength;
    (void)distance;
#endif
}

/**
 * Release the page cache for a range we've finished with.
 * Note that on osx this is effectively a noop as there is no page drop op available.
 */
static void verifyDropBehind(tr_sys_file_t fd, uint64_t offset, uint64_t length)
{
    // Align the start down to cover page boundaries
    uint64_t const pageMask = (uint64_t)verifyPageSize() - 1;
    uint64_t const start = offset & ~pageMask;
    tr_sys_file_advise(fd, start, (offset - start) + length, TR_SYS_FILE_ADVICE_DONT_NEED, NULL);
}

/**
 * Open a torrent file for sequential verification reads.
 * Returns TR_BAD_SYS_FILE if the file is missing or can't be opened.
 */
static tr_sys_file_t verifyOpenFile(tr_torrent* tor, tr_file_index_t fileIndex)
{
    char* filename = tr_torrentFindFileUnlocked(tor, fileIndex);
    tr_sys_file_t const fd = filename == NULL ? TR_BAD_SYS_FILE :
        tr_sys_file_open(filename, TR_SYS_FILE_READ | TR_SYS_FILE_SEQUENTIAL, 0, NULL);
    tr_free(filename);
    return fd;
}

/* Returns false if verify was interrupted */
static bool verifyTorrent(tr_torrent* tor, _Atomic bool* stopFlag, int sleepMsec)
{
    time_t end;
    tr_sha1_ctx_t sha;
    tr_sys_file_t fd = TR_BAD_SYS_FILE;

    uint64_t filePos = 0; // read head for current file
    uint64_t prefetchedTo = 0; // how far ahead we've hinted, within the current file

    tr_sys_file_t nextFd = TR_BAD_SYS_FILE; // pre-opened handle for fileIndex + 1
    bool nextOpened = false; // true once we've tried to open fileIndex + 1, even if it failed
    uint64_t nextPrefetchedTo = 0; // how far we've hinted into the next file

    uint64_t totalBytesRead = 0;

    bool pieceHadRealIO = false;
    uint32_t existingPiecesVerified = 0;

    uint64_t totalReadWaitNs = 0;
    uint64_t totalHashNs = 0;

    time_t lastSleptAt = 0;
    uint32_t piecePos = 0; // tracks bytes into the current piece, for hasher
    tr_file_index_t fileIndex = 0;
    tr_file_index_t openAttemptedIndex = TR_NO_FILE_INDEX;  // flags when attempted pre-open & don't retry
    tr_piece_index_t pieceIndex = 0;

    time_t const begin = tr_time();

    size_t const buflen = 1024 * 1024;  // 1MB buffer, independent of piece size

    uint8_t* buffer = tr_valloc(buflen);

    sha = tr_sha1_init();

    /* timeChecked already zeroed out in tr_verifyAdd() */
    tr_logAddTorDbg(tor, "%s", "verifying torrent...");
    bool stopped = false;
    while (pieceIndex < tor->info.pieceCount && fileIndex < tor->info.fileCount)
    {
        if (*stopFlag) {
            stopped = true;
            break;
        }
        uint64_t leftInFile;
        uint64_t chunkLen;
        uint64_t chunkPos;
        bool chunkIsReal = false;
        tr_file const* file = &tor->info.files[fileIndex];

        /* if we're starting a new file... (skipped if it was pre-opened and swapped in) */
        if (filePos == 0 && fd == TR_BAD_SYS_FILE && fileIndex != openAttemptedIndex)
        {
            fd = verifyOpenFile(tor, fileIndex);
            openAttemptedIndex = fileIndex;
            /* start this file's lookahead from scratch */
            prefetchedTo = 0;
            if (fd != TR_BAD_SYS_FILE)
            {
                verifyPrefetch(fd, &prefetchedTo, 0, file->length, verifyPrefetchLen);
            }
        }

#if TR_VERIFY_NEXT_FILE_PREFETCH
        /* Near EOF the per-file lookahead can't fill the window, so start on the next file. */
        if (fileIndex + 1 < tor->info.fileCount && file->length - filePos < verifyPrefetchLen)
        {
            tr_file const* nextFile = &tor->info.files[fileIndex + 1];

            if (!nextOpened)
            {
                nextFd = verifyOpenFile(tor, fileIndex + 1);
                nextOpened = true;
                nextPrefetchedTo = 0;
#if !TR_VERIFY_EXPLICIT_PREFETCH
                /* Hint the head of the next file. XNU's cluster_read_ahead() idles while the
                   page past its window is already cached, so a one-shot head hint doesn't
                   fight it: once reads pass the hinted range, read-ahead resumes at full size
                   (cl_ralen jumps to the read size). It also covers the first two reads of a
                   file, which read-ahead never serves (cl_lastr == -1 on the first read). */
                if (nextFd != TR_BAD_SYS_FILE && nextFile->length > 0)
                {
                    tr_sys_file_advise(nextFd, 0, MIN(nextFile->length, (uint64_t)verifyPrefetchLen),
                        TR_SYS_FILE_ADVICE_WILL_NEED, NULL);
                }
#endif // !TR_VERIFY_EXPLICIT_PREFETCH
            }

#if TR_VERIFY_EXPLICIT_PREFETCH
            /* Top up as the current file's tail shrinks, so current + next stays about one window. */
            if (nextFd != TR_BAD_SYS_FILE)
            {
                verifyPrefetch(nextFd, &nextPrefetchedTo, 0, nextFile->length,
                    verifyPrefetchLen - (size_t)(file->length - filePos));
            }
#endif // TR_VERIFY_EXPLICIT_PREFETCH
        }
#endif // TR_VERIFY_NEXT_FILE_PREFETCH

        /* read the next chunk of this file, regardless of piece boundaries */
        leftInFile = file->length - filePos;
        chunkLen = MIN(leftInFile, (uint64_t)buflen);

        if (fd != TR_BAD_SYS_FILE && chunkLen > 0)
        {
            uint64_t numRead;

            uint64_t const readStartNs = tr_raw_time_nsec();
            if (tr_sys_file_read_at(fd, buffer, chunkLen, filePos, &numRead, NULL) && numRead > 0)
            {
                totalReadWaitNs += tr_raw_time_nsec() - readStartNs;
                chunkLen = numRead;
                chunkIsReal = true;

                // Issue prefetch & drop calls before cpu-bound hashing to preserve
                // pipelining
                verifyPrefetch(fd, &prefetchedTo, filePos + numRead, file->length, verifyPrefetchLen);
                verifyDropBehind(fd, filePos, numRead);

                totalBytesRead += numRead;
            }
        }
        /* if the file is missing or the read failed, chunkLen bytes are skipped unhashed,
           so every piece touching them fails verification */

        /* feed the chunk to the hasher, one piece segment at a time */
        chunkPos = 0;
        while (chunkPos < chunkLen && pieceIndex < tor->info.pieceCount)
        {
            uint64_t const pieceLen = tr_torPieceCountBytes(tor, pieceIndex);
            uint64_t const segLen = MIN(chunkLen - chunkPos, pieceLen - piecePos);

            /* if we're starting a new piece... */
            if (piecePos == 0)
            {
                pieceHadRealIO = false;
            }

            if (chunkIsReal)
            {
                uint64_t const hashStartNs = tr_raw_time_nsec();
                tr_sha1_update(sha, buffer + chunkPos, (size_t)segLen);
                totalHashNs += tr_raw_time_nsec() - hashStartNs;
                pieceHadRealIO = true;
            }

            chunkPos += segLen;
            piecePos += (uint32_t)segLen;

            /* if we're finishing a piece... */
            if (piecePos == pieceLen)
            {
                uint8_t hash[SHA_DIGEST_LENGTH];

                if (pieceHadRealIO)
                {
                    existingPiecesVerified++;
                }

                tr_sha1_final(sha, hash);
                /* Hand the result to the event thread, which applies it under the
                 * session lock (tr_verifyApplyPending). This thread must not
                 * read or write tor->completion. */
                verifyPostResult(tor, pieceIndex,
                    memcmp(hash, tor->info.pieces[pieceIndex].hash, SHA_DIGEST_LENGTH) == 0);

                /* Dynamically sleep based on OS capability */
                const time_t now = tr_time();
                if (sleepMsec > 0 && lastSleptAt != now)
                {
                    lastSleptAt = now;
                    tr_wait_msec(sleepMsec);
                }

                sha = tr_sha1_init();
                pieceIndex++;
                piecePos = 0;
            }
        }

        /* move our offsets */
        filePos += chunkLen;

        /* if we're finishing a file... */
        if (filePos >= file->length)
        {
            if (fd != TR_BAD_SYS_FILE)
            {
                tr_sys_file_close(fd, NULL);
                fd = TR_BAD_SYS_FILE;
            }

            fileIndex++;
            filePos = 0;

            /* hand over the pre-opened next file, if any (fd may be TR_BAD_SYS_FILE if it
               was missing; setting openAttemptedIndex keeps us from retrying the open) */
            if (nextOpened)
            {
                fd = nextFd;
                prefetchedTo = nextPrefetchedTo;
                openAttemptedIndex = fileIndex;
                nextFd = TR_BAD_SYS_FILE;
                nextOpened = false;
            }
        }
    }

    /* cleanup */
    if (fd != TR_BAD_SYS_FILE)
    {
        tr_sys_file_close(fd, NULL);
    }

    if (nextFd != TR_BAD_SYS_FILE)
    {
        tr_sys_file_close(nextFd, NULL);
    }

    tr_sha1_final(sha, NULL);
    free(buffer);

    // This state should usually never happen and indicates corrupted metadata.
    // They will still be re-checked since setChecked was cleared for all.
    if (!stopped && pieceIndex < tor->info.pieceCount)
    {
        tr_logAddTorErr(tor, "Verification stopped at piece #%" PRIu32 " of %" PRIu32 ": ran out of files (%" PRIu32 ").",
            pieceIndex, tor->info.pieceCount, tor->info.fileCount);
    }

    /* stopwatch */
    end = tr_time();

    /* Only I/O stats here: whether pieces changed isn't known until the event
     * thread applies the results (logged in onVerifyDoneThreadFunc / tr_verifyRemove). */
    double avgPieceTimeMs = existingPiecesVerified > 0 ?
        (double)(totalReadWaitNs + totalHashNs) / existingPiecesVerified / 1000000.0 : 0.0;
    tr_logAddTorInfo(tor, "Verification %s after %" PRIu32 " of %" PRIu32 " pieces. Read %" PRIu64 " bytes in %d sec (%" PRIu64 " B/s).",
        stopped ? "interrupted" : "read finished", pieceIndex, tor->info.pieceCount,
        totalBytesRead, (int)(end - begin), (uint64_t)(totalBytesRead / (0.5 + (end - begin))));
    tr_logAddTorDbg(tor, "Avg read+hash time per piece: %.2f ms (across %" PRIu32 " read pieces).", avgPieceTimeMs,
        existingPiecesVerified);
    tr_logAddTorDbg(tor, "Read wait %" PRIu64 " ms, hash time %" PRIu64 " ms.", totalReadWaitNs / 1000000,
        totalHashNs / 1000000);
    return !stopped;
}

/***
****
***/

struct verify_node
{
    tr_torrent* torrent;
    tr_verify_done_func callback_func;
    void* callback_data;
    uint64_t current_size;
};

static struct verify_node currentNode;
static tr_list* verifyList = NULL;
static tr_thread* verifyThread = NULL;
static _Atomic bool stopCurrent = false;

static void verifyThreadFunc(void* unused UNUSED)
{
    int sleep_msec = 80; /* Generic default to throttle disk contention */

#ifdef __APPLE__
    /* Let macOS aggressively throttle this thread when other apps need the disk.
       Utility corresponds to tier 2. This also allows OS to reclaim pages
       early, effectively providing "no cache" behavior without inhibiting prefetch.
     */
    if (setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD, IOPOL_UTILITY) == 0)
    {
        /* Policy succeeded, safe to use lower sleep duration */
        sleep_msec = 15;
        tr_logAddDebug("Verify thread: Set iopol disk priority.");
    }
    else
    {
        tr_logAddInfo("Verify thread: could not set disk priority.");
    }
#endif

    for (;;)
    {
        tr_torrent* tor;
        struct verify_node* node;

        tr_lockLock(getVerifyLock());
        stopCurrent = false;
        node = verifyList != NULL ? verifyList->data : NULL;

        if (node == NULL)
        {
            currentNode.torrent = NULL;
            break;
        }

        currentNode = *node;
        tor = currentNode.torrent;
        tr_list_remove_data(&verifyList, node);
        tr_free(node);
        tr_lockUnlock(getVerifyLock());

        tr_logAddTorInfo(tor, "%s", _("Verifying torrent"));
        tr_torrentSetVerifyState(tor, TR_VERIFY_NOW);
        
        bool finished = verifyTorrent(tor, &stopCurrent, sleep_msec);

        TR_ASSERT(tr_isTorrent(tor));

        if (currentNode.callback_func != NULL)
        {
            (*currentNode.callback_func)(tor, /*aborted=*/ !finished, currentNode.callback_data);
        }
    }

    verifyThread = NULL;
    tr_lockUnlock(getVerifyLock());
}

static int compareVerifyByPriorityAndSize(void const* va, void const* vb)
{
    struct verify_node const* a = va;
    struct verify_node const* b = vb;

    /* higher priority comes before lower priority */
    tr_priority_t const pa = tr_torrentGetPriority(a->torrent);
    tr_priority_t const pb = tr_torrentGetPriority(b->torrent);

    if (pa != pb)
    {
        return pa > pb ? -1 : 1;
    }

    /* smaller torrents come before larger ones because they verify faster */
    if (a->current_size < b->current_size)
    {
        return -1;
    }

    if (a->current_size > b->current_size)
    {
        return 1;
    }

    return 0;
}

void tr_verifyAdd(tr_torrent* tor, tr_verify_done_func callback_func, void* callback_data)
{
    TR_ASSERT(tr_isTorrent(tor));
    TR_ASSERT(tr_sessionIsLocked(tor->session));
    tor->verifyChangedPieces = 0;
    tor->verifyFailedPieces = 0;

    /* Mark every piece as "needs check" before the verify thread sees this torrent.
     * Caller must have called tr_verifyRemove() first, so no results from an
     * earlier verify are still pending and none overwrite this. */
    tr_torrentSetChecked(tor, 0);
    tr_logAddTorInfo(tor, "%s", _("Queued for verification"));

    struct verify_node* node = tr_new(struct verify_node, 1);
    node->torrent = tor;
    node->callback_func = callback_func;
    node->callback_data = callback_data;
    node->current_size = tr_torrentGetCurrentSizeOnDisk(tor);

    tr_lockLock(getVerifyLock());
    tr_torrentSetVerifyState(tor, TR_VERIFY_WAIT);
    tr_list_insert_sorted(&verifyList, node, compareVerifyByPriorityAndSize);

    if (verifyThread == NULL)
    {
        verifyThread = tr_threadNew(verifyThreadFunc, NULL);
    }

    tr_lockUnlock(getVerifyLock());
}

/**
 * Compare va (verify_node list emlement) against vb (tr_torrent) search key
 * 0 if match, -1 if element is at lower address than key, 1 if element at higher address
 */
static int compareVerifyByTorrent(void const* va, void const* vb)
{
    struct verify_node const* a = va;
    uintptr_t const pa = (uintptr_t)a->torrent;
    uintptr_t const pb = (uintptr_t)vb;
    return (pa > pb) - (pa < pb);
}

// Called under session lock
bool tr_verifyRemove(tr_torrent* tor)
{
    TR_ASSERT(tr_isTorrent(tor));
    TR_ASSERT(tr_sessionIsLocked(tor->session));

    bool stoppedRunning = false;
    bool removedQueued = false;
    tr_lock* lock = getVerifyLock();
    tr_lockLock(lock);


    tr_verify_done_func callback_func = NULL;
    void* callback_data = NULL;

    // Verification in progress. Verify thread responsible for triggering callback
    if (tor == currentNode.torrent)
    {
        stoppedRunning = true;
        stopCurrent = true;

        while (tor == currentNode.torrent)
        {
            tr_lockUnlock(lock);
            tr_wait_msec(20);
            tr_lockLock(lock);
        }
    }
    else
    {
        // Was still queued. We must trigger the callback ourselves.
        struct verify_node* node = tr_list_remove(&verifyList, tor, compareVerifyByTorrent);

        tr_torrentSetVerifyState(tor, TR_VERIFY_NONE);

        if (node != NULL)
        {
            removedQueued = true;
            if (node->callback_func != NULL)
            {
                callback_func = node->callback_func;
                callback_data = node->callback_data;
            }

            tr_free(node);
        }
    }

    tr_lockUnlock(lock);
    if (removedQueued && callback_func) {
        (*callback_func)(tor, /*aborted=*/ true, callback_data);
    }

    tr_verifyApplyPending(tor);
    /* Everything the interrupted verify produced has now been applied, so the count is final. */
    if (stoppedRunning)
    {
        tr_torrentSetVerifyState(tor, TR_VERIFY_NONE);
        tr_logAddTorInfo(tor,
            "Verification interrupted. Status %d (%" PRIu32 " piece(s) changed, %" PRIu32 " previously complete piece(s) failed so far).",
            tor->verifyChangedPieces != 0, tor->verifyChangedPieces, tor->verifyFailedPieces);
    }
    return stoppedRunning || removedQueued;
}

void tr_verifyClose(tr_session* session UNUSED)
{
    tr_lockLock(getVerifyLock());

    stopCurrent = true;
    tr_list_free(&verifyList, tr_free);

    tr_lockUnlock(getVerifyLock());
}
