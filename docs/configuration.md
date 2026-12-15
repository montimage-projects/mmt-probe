# Configuration File

The configuration of MMT-Probe is defined in a file. This file is given to MMT-Probe via `-c` option of running command. 

If user does not give `-c` option, MMT-Probe will try to  find the configuration in `./mmt-probe.conf` in the current folder (where you are starting MMT-Probe).

If it does not find or there exist (syntax) errors in the file, then MMT-Probe will try to find in `/opt/mmt/probe/mmt-probe.conf`.

If no configuration file is found, MMT-Probe will stop its execution.

# Configuration Parameters

- `nb-thread` : 0 to disable multi-threading. There exists only one worker. The worker will be executed on the main thread.

   otherwise, `n` workers will be executed on `n` separate threads. The main thread will read packets then dispatch the packets to workers.  
   
   
## `socket-output.type`
new from v1.5.11:

- `TCP`
- `INTERNET`: alias of `TCP`
- `UDP`
- `UNIX`
- `BOTH` = `TCP` + `UNIX`


## `output.format`

- `CSV` (default, also used when the value is empty)
- `JSON`

The values are case-insensitive and select the format of the reports written to every output channel.


## `session-timeout`

`default-session-timeout`, `short-session-timeout`, `long-session-timeout` and
`live-session-timeout` are idle timeouts, in seconds, assigned when a session is
created or when a protocol classifier reclassifies it. Activity refreshes a
session; the timeout is not a limit on its total lifetime.

Two overload parameters protect the probe when traffic creates sessions faster
than the normal timeouts can release them:

- `overload-active-sessions` (default `100000`, range `0` to `100000000`) is the
  per-worker high-water mark. Set it to `0` to disable the protection.
- `overload-session-timeout` (default `1`, range `1` to `60000`) is the idle
  timeout, in seconds, assigned to sessions created while the worker is
  overloaded.

When the number of active sessions in a worker reaches the high-water mark,
subsequently created sessions use the overload timeout. Existing sessions keep
the timeout they already had. The normal default is restored when the active
count falls to at most half of the high-water mark. The lower recovery point is
hysteresis: restoring the long timeout merely because the count has fallen one
session below the high-water mark would make the protection oscillate on every
burst. Because MMT-DPI expiry uses whole capture-time
seconds, a one-second timeout expires at the next whole-second
boundary after the timeout milestone; depending on the packet's position in its
second, the effective idle lifetime is between one and two seconds.

Traffic below the high-water mark is unaffected. During overload, sessions that
remain idle for the shorter timeout can expire earlier than they would with the
normal default; active sessions continue to be refreshed by their packets.
The high-water mark is not a hard session-count cap: it selects when new sessions
start receiving the short lifetime, so the number present at one instant still
depends on the arrival rate. A smaller timeout lowers that lifetime but cannot be
less than MMT-DPI's whole-second expiry granularity.

The defaults are measurement-based operational protection, not protocol constants.
In the reproducible `test/overload-timeout/benchmark_overload_timeout.sh`
benchmark, 500000 synthetic one-packet SYN+URG flows arriving at 100000 packets/s
grew the unprotected probe to about 515 MiB peak RSS, versus about 238 MiB when
the protection was enabled with the lower test threshold 1000. Subtracting the
about 10 MiB startup footprint gives roughly 1 KiB of resident memory per active
one-packet session on that build. A high-water mark of 100000 therefore starts
the protection at roughly 100 MiB of incremental one-packet session state per
worker, high enough that ordinary busy traffic is unlikely to be evicted while
remaining far above the tens/hundreds of matching packets needed by the scan- and
flood-rate security rules. One second is the smallest nonzero
timeout representable by the configuration and is about 60 times shorter than the
normal 60-second default. Deployments with multiple workers or a smaller memory
budget should lower `overload-active-sessions`; deployments that need overload
sessions to survive longer can raise `overload-session-timeout`.

Both parameters can also be set with `-X session-timeout.overload-active-sessions=...`
and `-X session-timeout.overload-session-timeout=...`.

## `security.shed-on-overload`

`security.shed-on-overload` (default `false`) controls how the security module
reacts when the DPI session overload protection above is active. It has an
effect only when `session-timeout.overload-active-sessions` is nonzero. While a
worker is overloaded and shedding is enabled, packets belonging to sessions
created after that overload began are not encapsulated for MMT-Security.
Packets of sessions that already existed, and packets without a session,
continue to be verified. When the overload ends, verification of newly created
sessions resumes automatically.

The default `false` sends every packet to MMT-Security even during overload.
This preserves detection and alert completeness, but a spoofed-source
one-packet-flow flood can make the security engine's fixed-size,
reference-counted packet messages and the correlation instances/execution
traces that retain them grow without the shedding bound. Enable the parameter
on memory-constrained deployments or when flood traffic must not exhaust the
probe, accepting that security reports can be incomplete for sessions created
during an overload. DPI/session reporting still follows the overload timeout
rules in either mode. Traffic that never reaches
`session-timeout.overload-active-sessions` is unaffected.

When shedding is enabled and a worker enters session overload, the worker logs
a line of the form `DPI session overload shedding episode N started`. When
the episode ends, including when the capture or worker ends while overload is
still active, it logs `DPI session overload shedding episode N ended: M
sessions were not verified`. `M` is the number of distinct sessions whose
packets were actually shed on that worker during that episode. The parameter can also be set with
`-X security.shed-on-overload=true|false`.

## `event-report`

- `output-format`: Define the format of the output reports. If this parameter is present, then attribute `attributes` must not be present.
For example, if you want to output source and destination of IP addresses in a JSON format, then, you can use the following `event-report`:

```
event-report ip {
	enable = true
	event  = "ip.src"
	output-format = '{"source": "ip.src", "destination": "ip.dst"}'
	output-channel = {socket, stdout}
}
```
MMT-Probe will replace `ip.src` and `ip.dst` by the values of `src` and `dst` attributes of `ip` protocol. The other characters in the `output-format` will be keep as-i in the output message of the reports.

Note: If `output-format` is present, then the format of the output messages do not respect any more to the general structure of the reports, that is, the first field is report ID, the second is probe ID, etc.