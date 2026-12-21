---
agent: vuln
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 1
claims: 27
single_source_claims: 15
uncited_claims: 12
confidence: low
from_proposal: 20261104-142928.json
---

# Asynchronous Shutdown and Event Queue Vulnerabilities

## When it applies
- Applications with asynchronous event processing (message queues, event loops, callback systems)
- Communication software with call/session lifecycle management (VoIP, video conferencing, WebRTC)
- Any cleanup or teardown sequence that depends on queuing additional work
- State machines managing resource lifecycle where external input can influence state transitions

## Root cause pattern
Shutdown or cleanup logic depends on successfully queuing additional work to complete termination, but does not handle queue exhaustion or full-queue conditions. When the queue is full (often due to malicious flooding by a remote party), critical shutdown steps cannot execute, leaving resources (network streams, file handles, audio/video capture) active after the user believes they have terminated them. [ae3f2e420f3473ca]

The trust boundary violation: remote participants should never be able to influence local disconnect behavior. Shutdown must be authoritative from the local side regardless of remote actions. [ae3f2e420f3473ca]

## Investigation path
1. **Identify async shutdown sequences**: Find disconnect, hangup, close, or teardown functions in communication or session management code. Trace their implementation to see if they post work to queues or use async cleanup patterns. [ae3f2e420f3473ca]
2. **Check for queue operations in shutdown path**: Look for queue.push, post_task, send_event, or similar operations during teardown. Ask: what happens if this queue is full? Does shutdown silently fail, or is there fallback logic? [ae3f2e420f3473ca]
3. **Verify unconditional cleanup**: Shutdown logic must succeed even if earlier steps fail or resources are exhausted. Check for error handling around each cleanup step - does a failure to queue stop the entire teardown? [ae3f2e420f3473ca]
4. **Trace state machine transitions**: For call/session state machines (IDLE -> CONNECTING -> CONNECTED -> DISCONNECTING -> TERMINATED), verify whether external input from remote peer can prevent CONNECTED -> TERMINATED transition. All shutdown triggers must be authoritative from the local side. [ae3f2e420f3473ca]
5. **Test queue exhaustion during shutdown**: Attempt to fill the event queue (via remote peer flooding) while initiating local disconnect. Monitor whether audio/video streams actually terminate, and whether the UI correctly reflects connection state. [ae3f2e420f3473ca]
6. **Review bounded queue mechanisms**: If queues have size limits, check that overflow handling doesn't prevent critical operations like disconnect. Shutdown should have a fast-path that bypasses normal queueing. [ae3f2e420f3473ca]

## Variant hypotheses
- Other WebRTC libraries and VoIP implementations with similar event-driven architectures [ae3f2e420f3473ca]
- Session management in other real-time communication tools: video conferencing, screen sharing, remote desktop, streaming platforms
- Any resource cleanup that posts async work: file close, network disconnect, device release, crypto context teardown
- State machines where remote input is processed on the same queue as local control commands

## Detection ideas
- Monitor for sessions that remain in CONNECTED state despite user-initiated hangup
- Alert on audio/video capture device access continuing after call UI shows disconnected
- Track queue depth metrics during disconnect - flag events where queue is full during teardown
- Log when shutdown operations fail due to queue capacity

## Pitfalls
- Don't assume local control operations will always succeed just because they're initiated locally - check resource exhaustion paths [ae3f2e420f3473ca]
- UI state ("call ended") is not authoritative - verify that underlying resources (streams, devices, network sockets) are actually released
- Graceful shutdown is good, but critical operations like disconnect must have a forced/immediate path when graceful cleanup fails [ae3f2e420f3473ca]

## Takeaways
- When reviewing call/session teardown code, always check that cleanup logic can handle resource exhaustion (full queues, failed allocations) during shutdown - termination must be unconditional [ae3f2e420f3473ca]
- Event queue architectures need bounded queues with overflow handling that doesn't prevent critical operations like disconnect from completing [ae3f2e420f3473ca]
- In async shutdown sequences, verify that each step has a fallback if earlier steps fail or queues are full - shutdown should not depend on queuing more work [ae3f2e420f3473ca]
- To find variants: grep RingRTC and similar WebRTC libraries for disconnect/hangup functions, trace backward to find queue operations in the shutdown path, check if queue.push or similar can fail silently during teardown [ae3f2e420f3473ca]
- State machines managing call lifecycle are high-value targets - check whether external input (from remote peer) can interfere with local state transitions, especially CONNECTED -> TERMINATED [ae3f2e420f3473ca]
- Trust boundary: remote call participant should never be able to influence local disconnect behavior; all shutdown triggers must be authoritative from the local side regardless of remote actions [ae3f2e420f3473ca]

## Sources
- ae3f2e420f3473ca: https://www.malwarebytes.com/blog/bugs/2026/10/signal-bug-could-let-someone-keep-listening-after-you-hang-up (CVE-2026-113380: Signal RingRTC event queue exhaustion prevents call shutdown, audio continues after hangup)