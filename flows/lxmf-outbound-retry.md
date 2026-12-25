# Flow: LXMF outbound retry loop and per-message state machine

What `LXMRouter.process_outbound` actually does on each tick — the layer that wraps [`send-opportunistic-lxmf.md`](send-opportunistic-lxmf.md), [`send-link-lxmf.md`](send-link-lxmf.md), and [`send-propagated-lxmf.md`](send-propagated-lxmf.md) and decides when each happy-path operation runs, retries, gives up, or falls through.

The three send-* flows describe what happens for *one* attempt of each method. This doc describes how attempts are scheduled, how the per-message state advances, and when a message moves from retry-eligible to terminally `FAILED`. It is the missing piece for any client that wants delivery semantics matching upstream LXMF.

Pinned against **RNS 1.6.2 / LXMF 1.3.2**. Line numbers below are from those versions. The schedule described here dates from LXMF 1.2, which replaced LXMF 1.1's fixed 10-second retries with waits and attempt limits scaled to the path's round-trip time. The timelines below are measured by [`../tools/verify_lxmf_outbound_retry.py`](../tools/verify_lxmf_outbound_retry.py), which drives the real `process_outbound` on a fake clock.

---

## Cadence: how often process_outbound runs

`LXMRouter.jobloop` (`LXMF/LXMRouter.py:1021-1030` → `def jobloop(self)`) is a daemon thread that calls `LXMRouter.jobs` and then sleeps `PROCESSING_INTERVAL` seconds. `jobs` dispatches to `process_outbound` whenever its tick counter is divisible by `JOB_OUTBOUND_INTERVAL`:

| Constant | Value | File:line |
|---|---|---|
| `PROCESSING_INTERVAL` | `4` (seconds) | `LXMF/LXMRouter.py:38` → `PROCESSING_INTERVAL   = 4` |
| `JOB_OUTBOUND_INTERVAL` | `1` | `LXMF/LXMRouter.py:970` → `JOB_OUTBOUND_INTERVAL  = 1` |

So the **effective outbound tick is every 4 seconds.** Every per-message timer is sampled at this granularity: a 10-second wait is "the first tick at or after `now + 10 s`", which with 4-second ticks is 12 s.

`process_outbound` is also run outside the tick:

- **On submit, when a path is known.** `handle_outbound` starts it on a fresh thread (`LXMF/LXMRouter.py:2077-2127` → `if not unknown_path_requested: threading.Thread(target=self.process_outbound, daemon=True).start()`), so the first attempt doesn't wait for the next tick. When an OPPORTUNISTIC message is submitted with no path, it is not started: the first attempt waits for a tick (see below).
- **When a link comes up.** DIRECT and PROPAGATED links are built with `process_outbound` as their established callback.
- **When a slow-path message concludes** (see [Slow paths](#slow-paths-one-message-in-flight)).

`process_outbound` returns at once if another run holds `outbound_processing_lock` (`LXMF/LXMRouter.py:3055` → `if self.outbound_processing_lock.locked(): return`). A kick that lands during a running tick is dropped, not queued.

---

## Constants that drive retry behavior

All on `LXMRouter` (`LXMF/LXMRouter.py:37-48` → `MAX_DELIVERY_ATTEMPTS = 5`):

| Constant | Value | Meaning |
|---|---|---|
| `MAX_DELIVERY_ATTEMPTS` | `5` | Attempt cap on fast paths. On slow paths the per-message cap drops to as low as 3 (see below). |
| `DELIVERY_RETRY_WAIT` | `10` s | Minimum wait between attempts. The real wait is `max(10, round_trip)` plus jitter. |
| `PATH_REQUEST_WAIT` | `7` s | Minimum wait after a path request. The real wait is `max(7, medium_path_timeout)`. |
| `PATH_REQUEST_DEBOUNCE` | `60` s | Minimum spacing of LXMF's path requests to one destination while a slow interface is online. |
| `SLOW_INTERFACE_BITRATE` | `2000` bit/s | An online interface below this makes the debounce 60 s. |
| `AIRTIME_AWARE_MTU_TIME` | `0.5` s | One-way MTU time above which waits get jitter and opportunistic receipts get a longer timeout. |
| `MAX_PATHLESS_TRIES` | `1` | OPPORTUNISTIC only: sends without a path before the loop requests one. |
| `MESSAGE_EXPIRY` | `30*24*60*60` (30 days) | Propagation-node store lifetime. Not a send timeout. |
| `LINK_MAX_INACTIVITY` | `20*60` | Direct-link idle teardown (`clean_links`). `10*60` through LXMF 1.3.1. Since 1.3.2 only links that reached `ACTIVE` are torn down for inactivity. |
| `P_LINK_MAX_INACTIVITY` | `3*60` | Propagation-link idle teardown. |

---

## Round trip, waits and the attempt limit

Every wait comes from `schedule_attempt` (`LXMF/LXMRouter.py:2020-2038` → `def schedule_attempt(self, lxmessage, destination_hash, path_request = False):`), which estimates a round-trip time first.

**Round trip to a destination with a path** (`LXMF/LXMRouter.py:1975-1980` → `def destination_round_trip(self, destination_hash):`):

```
first_hop = RNS.Transport.first_hop_timeout(dest)       # MTU * next-hop per-byte latency + 6
mtu_time  = first_hop - DEFAULT_PER_HOP_TIMEOUT          # one MTU over the next hop's interface
round_trip = 2 * max(mtu_time, 0) + DEFAULT_PER_HOP_TIMEOUT     # DEFAULT_PER_HOP_TIMEOUT = 6
```

With no path, the round trip is `medium_path_timeout()`: a full MTU round trip on the slowest online interface plus 6 s, or 0 when no interface reports a bitrate (`RNS/Transport.py:3756-3759` → `def medium_path_timeout():`).

**After a send or link attempt** (`path_request=False`):

- `next_delivery_attempt = now + max(DELIVERY_RETRY_WAIT, round_trip)`.
- `max_delivery_attempts = max(3, round(5 * 10 / round_trip))` if `round_trip > 10`, else 5.
- If the one-way MTU time `(round_trip − 6) / 2` exceeds 0.5 s, a random `uniform(0, mtu_time)` is added to the wait, and `receipt_timeout = (max(10, round_trip) + mtu_time) * remaining_attempts + 4`. Otherwise `receipt_timeout = None`. `LXMessage.send` raises an OPPORTUNISTIC packet receipt's timeout to at least this (`LXMF/LXMessage.py:490` → `if self.receipt_timeout: receipt.set_timeout(max(receipt.timeout, self.receipt_timeout))`), so a late proof on a slow path still marks the message delivered.

**After a path request** (`path_request=True`): the round trip is `medium_path_timeout()`, the wait is `max(PATH_REQUEST_WAIT, round_trip)`, and `awaiting_path` is set. The limit and jitter rules above apply with that round trip.

**An attempt waiting on a path fires early.** `attempt_due` (`LXMF/LXMRouter.py:2015-2018` → `def attempt_due(self, lxmessage, destination_hash):`) is true once the wait has passed, or as soon as the path arrives while `awaiting_path` is set. So a path response cuts the wait to the next tick.

Worked values (verified):

| One-way MTU time | Round trip | Wait | Attempt limit |
|---|---|---|---|
| 0 s (TCP, fast links) | 6 s | 10 s | 5 |
| 2 s | 10 s | 10–12 s | 5 |
| 4 s | 14 s | 14–18 s | 4 |
| 10 s | 26 s | 26–36 s | 3 |
| 60 s | 126 s | 126–186 s | 3 |

The limit is recomputed on every `schedule_attempt`, so it follows the current path. `attempt_limit` returns `MAX_DELIVERY_ATTEMPTS` until the first schedule (`LXMF/LXMRouter.py:2011-2013` → `def attempt_limit(self, lxmessage):`).

---

## Path-request debounce

The retry loop requests paths through `LXMRouter.request_path` (`LXMF/LXMRouter.py:1990-2003` → `def request_path(self, destination_hash):`), not `RNS.Transport.request_path` directly. It refuses to repeat a request for the same destination inside a window:

- **60 s** (`PATH_REQUEST_DEBOUNCE`) while any online interface reports a bitrate below 2000 bit/s.
- Otherwise `max(PATH_REQUEST_WAIT, medium_path_timeout())`, which is 7 s on fast interfaces.

A refused request still counts the attempt. On a LoRa node, the path requests of consecutive attempts are mostly suppressed, so the air carries one path request per minute per destination.

---

## Slow paths: one message in flight

A target is **slow** when its round trip exceeds `DELIVERY_RETRY_WAIT` (10 s) (`LXMF/LXMRouter.py:2040-2047` → `def slow_path(self, destination_hash):`). The target is the recipient, or the outbound propagation node for PROPAGATED. Each send records `sent_on_slow_path`.

`slow_path_held` (`LXMF/LXMRouter.py:2058-2068` → `def slow_path_held(self, lxmessage, target_hash):`) holds an `OUTBOUND` message to a slow target when either:

- an earlier, unfinished message in the queue has the same target, or
- **any** message, to any destination, is in flight on a slow path: an OPPORTUNISTIC one in `SENT`, or a DIRECT or PROPAGATED one in `SENDING`.

These are two separate rules with different lifetimes:

1. **Per target, for the earlier message's whole life.** Later messages to the same target wait until it is finished, including while it waits for a path, builds a link or sits between attempts.
2. **Across all slow targets, only while a message is in flight.** A DIRECT or PROPAGATED message holds the others only in `SENDING`, on an active link. Requesting a path, building a link and waiting between attempts do not hold them, so an unreachable DIRECT recipient does not block messages to anyone else.

OPPORTUNISTIC messages are the exception to that last point. They stay in `SENT` between retries, so **one unreachable OPPORTUNISTIC recipient on a slow path holds every other slow-path message** until it is delivered or fails. Both rules verified by `tools/verify_lxmf_outbound_retry.py`.

So across all slow destinations, one message at a time is in flight, in queue order. A held message does not count attempts and is never failed for running out of them. When the in-flight message is delivered or propagated, its `concluded_callback` (`outbound_concluded`, `LXMF/LXMRouter.py:2070-2075` → `def outbound_concluded(self, lxmessage):`) starts `process_outbound` at once, so the next message doesn't wait for a tick.

A message whose path has just been dropped has no round trip, so its target stops counting as slow until the path returns.

---

## Per-message state machine

States from `LXMF/LXMessage.py:14-22` → `class LXMessage:`:

| State | Value | When |
|---|---|---|
| `GENERATING` | `0x00` | Stamp generation in progress (deferred-stamp messages only) |
| `OUTBOUND` | `0x01` | Queued in `pending_outbound`; not currently transmitting |
| `SENDING` | `0x02` | DIRECT or PROPAGATED transfer in flight (link packet awaiting proof, or Resource transferring) |
| `SENT` | `0x04` | OPPORTUNISTIC: packet sent, awaiting proof, and still retried. PROPAGATED: accepted by the propagation node, which is terminal success |
| `DELIVERED` | `0x08` | End-to-end PROOF received from the final recipient — only reachable for OPPORTUNISTIC and DIRECT |
| `REJECTED` | `0xFD` | Receiver explicitly rejected (e.g. a DIRECT Resource refused) |
| `CANCELLED` | `0xFE` | Sender called `LXMRouter.cancel_outbound` while still queued |
| `FAILED` | `0xFF` | Attempts exhausted, a send raised, or PROPAGATED with no node |

The valid-method enum is `LXMessage.OPPORTUNISTIC = 0x01`, `DIRECT = 0x02`, `PROPAGATED = 0x03`, `PAPER = 0x05` (`LXMF/LXMessage.py:30-33` → `OPPORTUNISTIC      = 0x01`).

A failed DIRECT or PROPAGATED transfer returns the message to `OUTBOUND`: a link packet whose proof times out tears its link down (`LXMF/LXMessage.py:646-651` → `def __link_packet_timed_out(self, packet_receipt):`), and so does a Resource that ends in anything but `COMPLETE` or `REJECTED` (`LXMF/LXMessage.py:627-635` → `def __resource_concluded(self, resource):`). The next tick then sees the closed link.

---

## Per-tick decision tree

`process_outbound` (`LXMF/LXMRouter.py:3054-3057` → `def process_outbound(self, sender = None):`) holds `outbound_processing_lock` across the whole tick and walks a copy of `pending_outbound` once. For each message it branches on terminal state first:

| Branch | Effect |
|---|---|
| `state == DELIVERED` | Remove from queue. Mark the destination's announce data for retention, update ticket-delivery stats, and for DIRECT perform backchannel identify on the link so the recipient can reply over it. |
| `method == PROPAGATED and state == SENT` | Remove from queue (PROPAGATED's terminal success state is SENT). |
| `state == CANCELLED` | Remove and fire `failed_callback`. |
| `state == REJECTED` | Remove and fire `failed_callback`. |
| Else | Per-method branch below. |

Every per-method branch has the same outer shape:

```python
held = self.slow_path_held(lxmessage, target)
if not held and lxmessage.delivery_attempts <= self.attempt_limit(lxmessage):
    ...                                    # attempt, if due
elif not held and self.attempt_due(lxmessage, target):
    self.fail_message(lxmessage)           # counter past the limit, and the last wait is over
```

`delivery_attempts` counts every scheduled action: a send, a link build, a path request or a path rediscovery. It is not a count of transmissions.

### OPPORTUNISTIC branch (`LXMF/LXMRouter.py:3110-3153` → `if lxmessage.method == LXMessage.OPPORTUNISTIC:`)

When an attempt is due:

1. **No path, and at least `MAX_PATHLESS_TRIES` (1) attempts made:** count the attempt, request the path (debounced), schedule a path wait.
2. **Exactly 2 attempts made, a path is known, and the last send used it** (`sent_on_path`): count the attempt and rediscover. Unless a path request for this destination is already pending, LXMF calls `Reticulum.drop_path` and, 0.5 s later on a separate thread, `RNS.Transport.request_path`, bypassing its own debounce but recording the time (`LXMF/LXMRouter.py:3135-3137` → `def rediscover_job():`). Waits `path_request_wait()` with `awaiting_path` set.
3. **Otherwise:** count the attempt, record whether a path was known, schedule the next attempt, and call `lxmessage.send()`. The message moves to `SENT`. The first send happens even with no path; RNS then broadcasts it on every interface.

An exception from `send()` fails the message immediately.

Because the counter is checked with `<=` before it is incremented, an OPPORTUNISTIC message runs up to `limit + 1` actions. It fails on the first due tick after that.

**Timeline, path known, no proof ever arrives, fast path** (verified, 4-second ticks):

| Time | Attempt | Action |
|---|---|---|
| +0 s | 1 | send (on submit) |
| +12 s | 2 | send |
| +24 s | 3 | drop path, request it again |
| +28 s | 4 | send (path answered, so the wait ends early) |
| +40 s | 5 | send |
| +52 s | 6 | send |
| +64 s | — | `FAILED` |

That is five transmissions, and about a minute before failure.

**Timeline, no path ever** (verified):

| Time | Attempt | Action |
|---|---|---|
| +0 s | — | `handle_outbound` requests the path and schedules a path wait. No attempt yet, and `process_outbound` is not started |
| +8 s | 1 | send without a path |
| +20 s | 2 | path request |
| +28, +36, +44, +52 s | 3–6 | path request |
| +60 s | — | `FAILED` |

On a slow path the limit falls to 3 or 4, the waits grow with the round trip, and the debounce suppresses most of the path requests.

### DIRECT branch (`LXMF/LXMRouter.py:3157-3242` → `elif lxmessage.method == LXMessage.DIRECT:`)

The branch looks for a link in `direct_links`, then `backchannel_links`:

**Link `ACTIVE`:** if the message is `OUTBOUND`, set the link as delivery destination and `send()`. The message moves to `SENDING`. If it is already `SENDING`, wait: the packet proof or Resource decides. This does not count an attempt.

**Link `CLOSED`:**

- If the link had activated, it died: request the path again (debounced).
- If it never activated, request the path again only the first time (`path_request_retried`, `LXMF/LXMRouter.py:3202` → `lxmessage.path_request_retried = True`).
- Either way, drop the link from both tables and, if `delivery_attempts + 1 < limit`, reschedule from now. This does not count an attempt.

**Link pending:** wait.

**No link, attempt due:** count the attempt and schedule. Then, if `delivery_attempts < limit`, build a link (path known) or request the path and schedule a path wait (no path). Otherwise fail.

The inner check is `<`, so DIRECT builds at most `limit − 1` links. With a limit of 5 it fails when the fifth attempt comes due.

**Timeline, path known, link requests never answered** (verified, with each link seen `CLOSED` on the tick after it is built; real establishment timeouts are longer, which stretches every gap):

| Time | Attempt | Action |
|---|---|---|
| +0 s | 1 | build link |
| +4 s | — | link closed, never activated: path requested once |
| +16 s | 2 | build link |
| +32 s | 3 | build link |
| +48 s | 4 | build link |
| +52 s | — | link closed; `4 + 1 < 5` is false, so no reschedule |
| +60 s | 5 | `FAILED` (the wait set at +48 s is over) |

The `set_link_established_callback(self.process_outbound)` re-entry is what lets the tick after a successful LRPROOF send at once — see [`send-link-lxmf.md`](send-link-lxmf.md) §2.

### PROPAGATED branch (`LXMF/LXMRouter.py:3246-3308` → `elif lxmessage.method == LXMessage.PROPAGATED:`)

The same as DIRECT, against the single `outbound_propagation_link` to `outbound_propagation_node`. Differences:

- **No node configured:** `handle_outbound` fails the message and raises `IOError` at submit (`LXMF/LXMRouter.py:2082` → `raise IOError("Attempt to send propagated message with no outbound propagation node configured")`). `process_outbound` fails any such message still queued. There is **no automatic fallback** between methods; a client must call `LXMRouter.set_outbound_propagation_node` before offering PROPAGATED.
- **Link closed:** the link is forgotten and the attempt rescheduled. There is no path re-request.
- The slow-path test uses the propagation node's round trip.

---

## The terminal transition: `fail_message`

`LXMF/LXMRouter.py:2940-2946` → `def fail_message(self, lxmessage):`:

```python
def fail_message(self, lxmessage):
    RNS.log(str(lxmessage)+" failed to send", RNS.LOG_DEBUG)

    lxmessage.progress = 0.0
    if lxmessage in self.pending_outbound: self.pending_outbound.remove(lxmessage)
    if lxmessage.state != LXMessage.REJECTED: lxmessage.state = LXMessage.FAILED
    self.__execute_failed_callback(lxmessage)
```

- `REJECTED` is preserved when present.
- The message is removed from `pending_outbound` synchronously, and `failed_callback` runs on the `process_outbound` thread, under the outbound lock. Callbacks must not block. An exception in the callback is logged and swallowed (`LXMF/LXMRouter.py:2933-2938` → `def __execute_failed_callback(self, lxmessage):`).
- There is **no automatic re-queue or method change**. Apps that want DIRECT → PROPAGATED fallback build it on `failed_callback`.

---

## What does NOT happen

- **No automatic DIRECT→PROPAGATED fallback.** LXMF never overrides `desired_method` on failure.
- **No exponential backoff.** Waits are `max(10, round_trip)` plus jitter, the same for every attempt on a given path.
- **No fixed budget.** On a fast path a message fails after about a minute. On a LoRa path with a 26 s round trip it gets 3 attempts with waits of 26–36 s each. A held message on a slow path waits behind others without any budget running down.
- **No persistence of `pending_outbound`.** A router restart drops queued messages; apps persist at their own level.
- **`MESSAGE_EXPIRY` is not a send timeout.** It governs the propagation-node store.
- **`SENT` is not `DELIVERED`.** OPPORTUNISTIC `SENT` means "transmitted, awaiting proof" and is still retried. PROPAGATED `SENT` means the node accepted it; the recipient may fetch it much later (see [`send-propagated-lxmf.md`](send-propagated-lxmf.md) §6).
- **The submit-time path preamble is OPPORTUNISTIC-only.** DIRECT and PROPAGATED request the path from their no-link branch on the first tick.

---

## Source map

| Concern | Citation |
|---|---|
| Class constants | `LXMF/LXMRouter.py:37-48` → `MAX_DELIVERY_ATTEMPTS = 5` |
| `jobloop` daemon | `LXMF/LXMRouter.py:1021-1030` → `def jobloop(self)` |
| Round trip | `LXMF/LXMRouter.py:1975-1980` → `def destination_round_trip(self, destination_hash):` |
| Path-request debounce | `LXMF/LXMRouter.py:1990-2003` → `def request_path(self, destination_hash):` |
| Attempt limit, due check | `LXMF/LXMRouter.py:2011-2018` → `def attempt_limit(self, lxmessage):` |
| `schedule_attempt` | `LXMF/LXMRouter.py:2020-2038` → `def schedule_attempt(self, lxmessage, destination_hash, path_request = False):` |
| Slow-path hold | `LXMF/LXMRouter.py:2040-2075` → `def slow_path(self, destination_hash):` |
| `handle_outbound` | `LXMF/LXMRouter.py:2077-2127` → `def handle_outbound(self, lxmessage):` |
| `fail_message` | `LXMF/LXMRouter.py:2940-2946` → `def fail_message(self, lxmessage):` |
| `process_outbound` | `LXMF/LXMRouter.py:3054-3308` → `def process_outbound(self, sender = None):` |
| Message states | `LXMF/LXMessage.py:14-22` → `class LXMessage:` |
| Receipt timeout on send | `LXMF/LXMessage.py:478-490` → `def send(self):` |
| Medium path timeout | `RNS/Transport.py:3756-3759` → `def medium_path_timeout():` |
