# Design note: formatting audit entries off the main thread

Status: investigation only, no code. Checked against the Valkey 9.1.0 source.

## Why

Every audited command is formatted on the Valkey main thread before it is
queued. That work has to finish before the main thread serves the next
command. A micro-benchmark of the module's own text formatting (one `SET`
entry, gcc -O2, x86-64):

| Step | Cost per entry |
|------|----------------|
| Whole entry: argument string, timestamp, final `snprintf` | 657 ns (`TZ` set), 1554 ns (`TZ` unset) |
| Of which `time` + `localtime` + `strftime` | 163 ns (`TZ` set), 972 ns (`TZ` unset) |
| Copying the same raw fields instead | 2 ns |

`TZ` is usually unset for system services. In that case glibc's
`localtime()` checks `/etc/localtime` on every call, which is most of the
cost. That part can be fixed on its own, see "Independent quick win" below.

The question is whether formatting should move to the writer thread by
holding on to the command's arguments with `ValkeyModule_RetainString` and
formatting them there.

## What the command result event hands the module

`moduleFireCommandResultEvent` in `src/module.c` builds the argv from
`c->original_argv`, if the command was rewritten, else from `c->argv`.
Arguments that `SET` and others turned into integer encoding are decoded
into temporary string objects. Those temporaries are freed with
`decrRefCount` right after the event returns. Rejected events pass
`c->argv` as is.

So the strings are only guaranteed to live for the duration of the
callback. To use them later, the module has to take a reference.

## Option A: `ValkeyModule_RetainString`, format in the writer

### Taking the reference (main thread)

`ValkeyModule_RetainString(NULL, s)` is `incrRefCount(s)`. This is fine on
the main thread, in the callback. `ValkeyModule_HoldString` is the safer
variant: it copies objects with the static refcount instead of
panicking.

### Releasing it safely

`ValkeyModule_FreeString(NULL, s)` is `decrRefCount(s)`, and that is the
problem:

- `refcount` is a 29-bit bitfield in the object header (`struct
  serverObject`). The header word also holds the `hasexpire`, `hasembkey`
  and `hasembval` flags. Increments and decrements are plain
  read-modify-writes, not atomic.
- The main thread changes the same counters on the same objects. It
  releases `c->argv` when the command finishes (`freeClientArgv`), and it
  releases the decoded temporaries after the event. A decrement on the
  writer thread can race with these and lose an update. The result is a
  leaked object, or one freed while still in use.
- `decrRefCount` can also free the object through `zfree`. Valkey's
  allocator and its memory accounting expect that on the main thread, or
  with the server lock held.

So releases have to happen on the main thread. The ways to get there:

1. **Return queue, drained by the main thread.** The writer moves the
   records it has written onto a free list (mutex or single-producer
   queue). The main thread frees them, cheaply, the next time it queues an
   entry. A `ValkeyModuleEvent_EventLoop` before-sleep hook or a 100 ms
   timer covers idle periods. This is the cleanest option.
2. **`ValkeyModule_EventLoopAddOneShot` from the writer.** The function is
   documented as callable from other threads and runs its callback on the
   main thread. Call it once per written batch, not per entry, to free
   that batch's strings. It is simpler, but adds an event-loop wake-up per
   batch.
3. **`ValkeyModule_ThreadSafeContextLock` in the writer.** This takes the
   server lock to free strings on the writer thread. While held, it
   blocks the main thread, so it gives back the time we wanted to save.
   Not recommended.

On module unload, every record still queued must be released on the main
thread before the buffer is freed.

### Reading on the writer

The writer must not call `ValkeyModule_*` functions on retained strings.
`ValkeyModule_StringPtrLen` reads the object header, the same word the
main thread changes when it adjusts the refcount. Instead, take the
pointer and length with `StringPtrLen` on the main thread when retaining,
and give only `(ptr, len)` to the writer.

The bytes behind that pointer stay unchanged while the module holds a
reference. By the time the event fires, the command has already put its
own copy into the keyspace: `objectSetKeyAndExpire` embeds the value or
duplicates it. In-place string updates (`APPEND`, `SETRANGE`) go through
`dbUnshareStringValue`, which copies the string when its refcount is not
1. Valkey changes could break this, so it needs a test that keeps
retained arguments while the same keys are modified.

### Memory under backlog

This is the main cost of option A.

- **Today, memory is bounded.** The ring holds formatted, already
  truncated entries: the payload is cut to `audit.payload_maxsize`
  (default 1024) and other arguments to 50 bytes. The ring is
  `audit.buffer_size`, 16 MB by default.
- **With retained arguments, it is not.** Each queued entry keeps its
  whole arguments alive until the writer has written it and the main
  thread has freed it. If the destination stalls, memory grows with the
  full size of every argument of every queued command, regardless of
  `buffer_size`. Example: 50k `SET`/s with 4 KB values and a destination
  that stalls for 30 s keeps about 6 GB alive, against a 16 MB ring.
- **It also counts against `maxmemory`.** That memory is in `used_memory`,
  so a slow audit destination could make Valkey evict user keys or reject
  writes with OOM errors.

To be safe, option A would need a retained-bytes budget, summing
`sdsalloc` of each held string. Over the budget, it would fall back to
copying a truncated prefix, or drop the entry and count it as today. It
also needs a per-entry allocation on the main thread for the record of
held pointers.

## Option B (recommended): copy the bounded fields, format in the writer

The main thread copies the already-truncated raw fields into the ring as
one compact binary record:
- a header: lengths, timestamp, category, result, `duration_us`,
  `keys_modified`, client id and port, and the format;
- then the bytes of the command name, key, truncated payload, up to three
  50-byte arguments, username, client IP and error text.

The writer turns records into text, JSON or CSV.

- **Main thread:** a few `memcpy`s, tens of nanoseconds, instead of
  0.7-1.6 µs of `snprintf`, `strftime` and `localtime`.
- **Memory:** still bounded by `audit.buffer_size`, because the record
  holds the same truncated data the formatted line holds today.
- **Thread safety:** no shared objects, no refcounts, no return queue.
  The writer only reads its own bytes.
- **Cost:** the formatters move to the writer and must be thread-safe
  (`localtime_r`; `server_hostname` is already set once at load). The
  format must be stored in each record, or `CONFIG SET audit.format`
  would apply to entries already queued. The item 4 and 5 rules still
  hold: the writer drains whole records and writes formatted text in
  batches.
- **Syslog:** the writer formats each record into its own scratch buffer
  and passes it to `syslog()`. Entries that wrap around the end of the
  ring no longer need special handling.

Option B gets the main-thread saving of option A without its unbounded
memory, and without the cross-thread release problem.

Once formatting is off the main thread, smaller per-entry costs there
matter more. One to revisit then: `circularBufferWrite` turns the
monotonic `buffer_written` counter into a ring position with
`% buffer_size`, a 64-bit divide (about 10 ns) on every entry. Requiring
a power-of-two `audit.buffer_size` would make it a mask, but changes
which values the config accepts; keeping a separately wrapped head index
avoids that, at the cost of a second variable the two threads must keep
consistent.

## Independent quick win: cache the timestamp

Format the timestamp once per second with `localtime_r` and reuse it for
every entry in that second. This saves 160-970 ns per entry with no
change in output. The one difference: like `localtime_r` itself, it
picks up a change to `/etc/localtime` only on the next restart or
`tzset()`. This can be done with or without option B.

## Suggested next steps

1. Timestamp cache (small, separate PR).
2. Prototype option B for the text format behind a compile-time switch.
   Measure with `test/perf/bench_write_path.sh`, and check that the text,
   JSON and CSV output stay byte-identical.
3. Choose option A only if a need appears that option B cannot meet, for
   example logging full payloads. In that case, include the
   retained-bytes budget and the main-thread return queue described
   above.
