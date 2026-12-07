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

#include "TrThreaad.h"

static void runBlockTrampoline(void * ctx) // libtransmission thread
{
    void (^block)(void) = (__bridge_transfer void (^)(void))ctx;
    block();
}

@implementation TRLibRequest
- (instancetype) initWithWork: (id (^)(void)) work apply: (void (^)(id result)) apply
{
    if ((self = [super init]))
    {
        _work = [work copy];
        _apply = [apply copy];
    }
    return self;
}
@end

void TRRunOnLibThread(tr_session * session, id (^work)(void), void (^completion)(id result))
{
    NSCParameterAssert(session != NULL);
    NSCParameterAssert(work != nil);
    NSCParameterAssert(completion != nil);
    NSCAssert([NSThread isMainThread], @"TRRunOnLibThread must be called on the main thread");

    // __block storage is shared by job and the main-queue block.
    __block id (^workRef)(void) = [work copy];
    __block void (^completionRef)(id) = [completion copy];

    void (^job)(void) = ^{
        id result = nil;
        @autoreleasepool
        {
            result = workRef();
        }
        // still under the session lock here (held by tr_sessionRunLockedInEventThread)
        dispatch_async(dispatch_get_main_queue(), ^{
            completionRef(result);
            // clearing here ensures that dealloc runs on main
            workRef = nil;
            completionRef = nil;
        });
    };

    tr_sessionRunLockedInEventThread(session, runBlockTrampoline, (__bridge_retained void *)[job copy]);
}

void TRRunRequestsOnLibThread(tr_session * session, NSArray<TRLibRequest *> * requests, void (^completion)(void))
{
    NSArray * const reqs = [requests copy]; // immutable snapshot, safe to read from the lib thread

    TRRunOnLibThread(session, ^id {
        NSMutableArray * results = [NSMutableArray arrayWithCapacity: [reqs count]];
        for (TRLibRequest * r in reqs)
            [results addObject: r.work() ?: [NSNull null]];
        return results;
    }, ^(NSArray * results) {
        [reqs enumerateObjectsUsingBlock: ^(TRLibRequest * r, NSUInteger i, BOOL * stop) {
            id result = results[i];
            r.apply(result == [NSNull null] ? nil : result);
        }];
        if (completion)
            completion();
    });
}