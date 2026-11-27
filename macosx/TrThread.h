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

#pragma once

#import <Cocoa/Cocoa.h>

#include <libtransmission/transmission.h>

// A unit of libtransmission work: work runs on the lib thread under the session lock,
// apply runs on main with work's result. Immutable once created.
@interface TRLibRequest : NSObject
- (instancetype) initWithWork: (id (^)(void)) work apply: (void (^)(id result)) apply;
@property (nonatomic, readonly, copy) id (^work)(void);
@property (nonatomic, readonly, copy) void (^apply)(id result);
@end

// Runs all requests in one event-thread pass under one lock hold, applies them in order in one main-queue
// block, then calls completion.
void TRRunRequestsOnLibThread(tr_session * session, NSArray<TRLibRequest *> * requests, void (^completion)(void));

/** 
 * Runs work on the libtransmission thread with the session lock held, then completion on main with its result.
 * work must copy everything out, must not touch main-thread state, and must never dispatch_sync to main.
 * If the session is closing, neither block may run. */
void TRRunOnLibThread(tr_session * session, id (^work)(void), void (^completion)(id result));