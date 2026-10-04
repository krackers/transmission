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
        tr_sys_file_advise(fd, *prefetchedTo, target - *prefetchedTo, TR_SYS_FILE_ADVICE_WILL_NEED, NULL);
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

static bool verifyTorrent(tr_torrent* tor, bool* stopFlag, int sleepMsec)
{
    time_t end;
    tr_sha1_ctx_t sha;
    tr_sys_file_t fd = TR_BAD_SYS_FILE;

    uint64_t filePos = 0; // read head for current file
    uint64_t prefetchedTo = 0; // how far ahead we've hinted, within the current file
    uint64_t totalBytesRead = 0;

    uint64_t pieceStartTime = 0;
    bool pieceHadRealIO = false;
    uint64_t totalPieceVerifyTimeNs = 0;
    uint32_t existingPiecesVerified = 0;

    uint64_t totalReadWaitNs = 0;
    uint64_t totalHashNs = 0;

    bool changed = false;
    bool hadPiece = false;
    time_t lastSleptAt = 0;
    uint32_t piecePos = 0; // tracks bytes into the current piece, for hasher
    tr_file_index_t fileIndex = 0;
    tr_file_index_t prevFileIndex = !fileIndex;
    tr_piece_index_t pieceIndex = 0;

    time_t const begin = tr_time();

    size_t const buflen = 1024 * 1024;  // 1MB buffer

    uint8_t* buffer = tr_valloc(buflen);

    sha = tr_sha1_init();

    tr_logAddTorDbg(tor, "%s", "verifying torrent...");
    tr_torrentSetChecked(tor, 0);

    while (!*stopFlag && pieceIndex < tor->info.pieceCount && fileIndex < tor->info.fileCount)
    {
        uint64_t leftInPiece;
        uint64_t bytesThisPass;
        uint64_t leftInFile;
        tr_file const* file = &tor->info.files[fileIndex];

        /* if we're starting a new piece... */
        if (piecePos == 0)
        {
            hadPiece = tr_torrentPieceIsComplete(tor, pieceIndex);

            pieceStartTime = tr_raw_time_nsec();
            pieceHadRealIO = false;
        }

        /* if we're starting a new file... */
        if (filePos == 0 && fd == TR_BAD_SYS_FILE && fileIndex != prevFileIndex)
        {
            char* filename = tr_torrentFindFile(tor, fileIndex);
            fd = filename == NULL ? TR_BAD_SYS_FILE : tr_sys_file_open(filename, TR_SYS_FILE_READ | TR_SYS_FILE_SEQUENTIAL, 0,
                NULL);
            tr_free(filename);
            prevFileIndex = fileIndex;
            /* start this file's lookahead from scratch */
            prefetchedTo = 0;
            if (fd != TR_BAD_SYS_FILE)
            {
                verifyPrefetch(fd, &prefetchedTo, 0, file->length, verifyPrefetchLen);
            }
        }

        /* figure out how much we can read this pass */
        leftInPiece = tr_torPieceCountBytes(tor, pieceIndex) - piecePos;
        leftInFile = file->length - filePos;
        bytesThisPass = MIN(leftInFile, leftInPiece);
        bytesThisPass = MIN(bytesThisPass, buflen);

        /* read a bit */
        if (fd != TR_BAD_SYS_FILE)
        {
            uint64_t numRead;

            uint64_t const readStartNs = tr_raw_time_nsec();
            if (tr_sys_file_read_at(fd, buffer, bytesThisPass, filePos, &numRead, NULL) && numRead > 0)
            {
                uint64_t hashStartNs;
                totalReadWaitNs += tr_raw_time_nsec() - readStartNs;
                bytesThisPass = numRead;

                // Issue prefetch & drop calls before cpu-bound hashing to preserve
                // pipelining
                verifyPrefetch(fd, &prefetchedTo, filePos + numRead, file->length, verifyPrefetchLen);
                verifyDropBehind(fd, filePos, bytesThisPass);

                hashStartNs = tr_raw_time_nsec();
                tr_sha1_update(sha, buffer, bytesThisPass);
                totalHashNs += tr_raw_time_nsec() - hashStartNs;

                totalBytesRead += bytesThisPass;
                pieceHadRealIO = true;
            }
        }

        /* move our offsets */
        leftInPiece -= bytesThisPass;
        leftInFile -= bytesThisPass;
        piecePos += bytesThisPass;
        filePos += bytesThisPass;

        /* if we're finishing a piece... */
        if (leftInPiece == 0)
        {
            time_t now;
            bool hasPiece;
            uint8_t hash[SHA_DIGEST_LENGTH];

            uint64_t const pieceEndTime = tr_raw_time_nsec();
            if (pieceHadRealIO)
            {
                totalPieceVerifyTimeNs += pieceEndTime - pieceStartTime;
                existingPiecesVerified++;
            }

            tr_sha1_final(sha, hash);
            hasPiece = memcmp(hash, tor->info.pieces[pieceIndex].hash, SHA_DIGEST_LENGTH) == 0;

            if (hasPiece || hadPiece)
            {
                tr_torrentSetHasPiece(tor, pieceIndex, hasPiece);
                changed |= hasPiece != hadPiece;
            }

            tr_torrentSetPieceChecked(tor, pieceIndex);
            now = tr_time();

            if (hasPiece != hadPiece)
            {
                tr_logAddTorInfo(tor, "Torrent piece #%" PRIu32 " changed after verification (%d seconds). Had %d, now %d",
                    pieceIndex, (int)(now - begin), hadPiece, hasPiece);
            }

            tor->anyDate = now;

            /* Dynamically sleep based on OS capability */
            if (sleepMsec > 0 && lastSleptAt != now)
            {
                lastSleptAt = now;
                tr_wait_msec(sleepMsec);
            }

            sha = tr_sha1_init();
            pieceIndex++;
            piecePos = 0;
        }

        /* if we're finishing a file... */
        if (leftInFile == 0)
        {
            if (fd != TR_BAD_SYS_FILE)
            {
                tr_sys_file_close(fd, NULL);
                fd = TR_BAD_SYS_FILE;
            }

            fileIndex++;
            filePos = 0;
        }
    }

    /* cleanup */
    if (fd != TR_BAD_SYS_FILE)
    {
        tr_sys_file_close(fd, NULL);
    }

    tr_sha1_final(sha, NULL);
    free(buffer);


    // This state should usually never happen and indicates corrupted metadata.
    // They will still be re-checked since setChecked was cleared for all.
    if (!*stopFlag && pieceIndex < tor->info.pieceCount)
    {
        tr_logAddTorErr(tor, "Verification stopped at piece #%" PRIu32 " of %" PRIu32 ": ran out of files (%" PRIu32 ").",
            pieceIndex, tor->info.pieceCount, tor->info.fileCount);
    }

    /* stopwatch */
    end = tr_time();

    double avgPieceTimeMs = existingPiecesVerified > 0 ?
        (double)totalPieceVerifyTimeNs / existingPiecesVerified / 1000000.0 : 0.0;
    tr_logAddTorInfo(tor, "Verification finished. Status %d. Read %" PRIu64 " bytes in %d sec (%" PRIu64 " B/s).",
        changed, totalBytesRead, (int)(end - begin), (uint64_t)(totalBytesRead / (0.5 + (end - begin))));
    tr_logAddTorDbg(tor, "Avg real piece IO time: %.2f ms (across %" PRIu32 " read pieces).", avgPieceTimeMs,
        existingPiecesVerified);
    tr_logAddTorDbg(tor, "Read wait %" PRIu64 " ms, hash time %" PRIu64 " ms.", totalReadWaitNs / 1000000,
        totalHashNs / 1000000);
    return changed;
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
static bool stopCurrent = false;

static tr_lock* getVerifyLock(void)
{
    static tr_lock* lock = NULL;

    if (lock == NULL)
    {
        lock = tr_lockNew();
    }

    return lock;
}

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
        bool changed = false;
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
        
        changed = verifyTorrent(tor, &stopCurrent, sleep_msec);

        tr_torrentSetVerifyState(tor, TR_VERIFY_NONE);
        TR_ASSERT(tr_isTorrent(tor));

        if (!stopCurrent && changed)
        {
            tr_torrentSetDirty(tor);
        }

        if (currentNode.callback_func != NULL)
        {
            (*currentNode.callback_func)(tor, stopCurrent, currentNode.callback_data);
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

static int compareVerifyByTorrent(void const* va, void const* vb)
{
    struct verify_node const* a = va;
    tr_torrent const* b = vb;
    return a->torrent - b;
}

void tr_verifyRemove(tr_torrent* tor)
{
    TR_ASSERT(tr_isTorrent(tor));

    tr_lock* lock = getVerifyLock();
    tr_lockLock(lock);

    if (tor == currentNode.torrent)
    {
        stopCurrent = true;

        while (stopCurrent)
        {
            tr_lockUnlock(lock);
            tr_wait_msec(100);
            tr_lockLock(lock);
        }
    }
    else
    {
        struct verify_node* node = tr_list_remove(&verifyList, tor, compareVerifyByTorrent);

        tr_torrentSetVerifyState(tor, TR_VERIFY_NONE);

        if (node != NULL)
        {
            if (node->callback_func != NULL)
            {
                (*node->callback_func)(tor, true, node->callback_data);
            }

            tr_free(node);
        }
    }

    tr_lockUnlock(lock);
}

void tr_verifyClose(tr_session* session UNUSED)
{
    tr_lockLock(getVerifyLock());

    stopCurrent = true;
    tr_list_free(&verifyList, tr_free);

    tr_lockUnlock(getVerifyLock());
}
