# Same-file native maintenance

SAC1 retains the four-byte `SAC1` magic and the same canonical object IDs.
These are native storage operations. They need no other file: programs find each
other through locks on the archive, and a journal is inside the archive while it
is needed.

| Operation | Readers | File length | Allocated filesystem blocks |
| --- | --- | --- | --- |
| `compact_in_place(options)` | Requires no active native pins | Shrinks to the current commit closure | Releases the truncated tail |
| `reclaim_online(options)` | Retains both durable heads and every registered native pin | Preserves length and all record boundaries | Punches dead payload interiors when requested |
| `compact()` | Existing copy and replace implementation | New inode contains current closure | Old inode lives until its readers release it |

Run `sac compact-in-place database.sac` offline, or `sac reclaim database.sac`
with cooperating native readers. `sac reclaim database.sac --no-punch` only
builds the disposable reuse index. JSON output reports logical and allocated
bytes, retained/dead frames, punched bytes, reusable bytes, moved bytes,
a conservative peak journal bound and elapsed time.

## Reader and filesystem contract

Same-file maintenance requires an owner-private regular live file (no group or
other permission bits), the native exclusive writer lock and a local filesystem
with locks on file ranges and fsync. `NativeReader::open`, `open_file`,
`NativeStore::pin` and read-only native stores register their root for their
lifetime. Hard links and independent processes participate, whatever their
environment is. The system ends the registration of a process that stopped.

An old pin retains its authenticated root closure, rather than arbitrary
unreachable objects in its historical byte range. Raw `File`, `ReadAt`, HTTP
and foreign runtimes do not register. Close those readers before same-file maintenance, or use copy and replace. Copy and replace
remains the choice for uncoordinated readers and cross-host access. Native root
admission and whole-file validation can return `Busy` while maintenance holds
the admission gate; retry them. Existing readers can keep reading reachable
immutable objects during online reclamation. `begin_reclamation` captures the
old prefix and live roots; run `OnlineReclamation::reclaim` on a worker and call
`finish_reclamation` to install the index. Writer publications keep appending
outside that prefix while the worker runs. Old-prefix reuse and other physical
maintenance are excluded until the job ends. Newly admitted roots derive their
old-prefix objects from the captured roots; new objects append outside it.
Dropping the job abandons only its reusable index. The synchronous
`reclaim_online` convenience occupies its caller until the operation completes.
There is no hard latency guarantee for filesystem I/O, admission or publication.

## Locks

Everyone who uses a live file locks ranges of the file itself, at offsets from
2^62 on, where no data can be. The locks are advisory, belong to an open file
description (`F_OFD_SETLK`) and leave nothing behind:

| Offset from 2^62 | Lock |
| --- | --- |
| 0 | The writer has it exclusively |
| 1 | Admission and validation share it. Maintenance has it exclusively |
| 8 + E + K | Each reader shares it. `E` is the end of its publication, a multiple of 8. `K` is 1, or 0 for a reader without a publication, which needs the prefix up to `E` |

Maintenance asks the system which offsets of the last kind are locked. For each,
the trailer before `E` names the root that it must keep. It stops with `Busy` or
an integrity error if it finds a lock that it does not understand.

A lock belongs to a description, and all copies of a descriptor share one. So
`open_file` opens the given file once more. If the system does not permit that,
for example on Linux without `/proc`, it reports `Unsupported`, and
`NativeReader::open` works. A filesystem without such locks permits reading and
no writing or maintenance.

A name without a file cannot be locked like that. The writer that creates an
archive therefore has a lock file beside it, `.sac1-publication-*.lock`, until it
closes. A file that a killed writer leaves is used and removed by the next one
that creates this name. An existing archive needs no lock file, except on Windows.

### Earlier builds

Builds before this protocol registered readers in `~/.sac-native`. This version
creates nothing there. It works together with them as follows:

- A writer of an earlier build and any user of this version exclude each other
  with `Busy`, also if the latter only reads. On Linux, this version shares a
  `flock` of the file for that, except on network filesystems.
- Maintenance stops with `Busy` while a reader of an earlier build has the file
  open. A reader of an earlier build that comes later rejects a file that is
  being compacted in place.
- If an earlier build was interrupted during maintenance, this version does not
  open the file and says so. Open the file for writing with that build once.
- This version removes what those builds left in `~/.sac-native`, a few
  directories each time that it opens a live file, and in the end
  `~/.sac-native` itself.

A directory is removed only if all of this is certain:

- It is a private directory of this user, on a local disk, with the exact name
  that earlier builds give.
- Its archive no longer exists and nobody has used the directory for ten minutes,
  or nobody has used it for a day. Only macOS can tell whether an archive with a
  given number exists.
- Nobody has a lock in it. A lock that cannot be tested counts as held.
- It has no journal, and nothing else that those builds did not write.

The last three are checked while its gate is locked, so nobody can register
meanwhile. The gate goes last. After a crash, the rest is removed later.

Otherwise it stays, and the command that found it is not affected. A program of an
earlier build that opens an archive for the first time after a day, at the very
moment of the removal, can fail with `No such file or directory` and works when it
is repeated. Its data is never at risk.

## Journal

The first page of a live file is zero from offset 128, and every SAC reader
rejects a file where it is not. While data changes in place, a note there says
where the journal is, after the end of the data. So every reader, also one that
does not know the journal, rejects a file that is half changed.

| Part | Content |
| --- | --- |
| Note, at offset 128 | `SAC1WORK`, the kind of work (1 slide, 2 reuse, 3 truncate), an ID, the offset of the journal, the length of the file without it, and a hash |
| Slide | Both preambles, the new root, the extent of the change and the hash of the rows |
| Rows | For each frame that stays, its reference and its new offset |
| Two redo records | By turns, the next bytes to write, with a hash |

The journal is durable before the note is, and the note is before the first
change. Each redo record is durable before its bytes are written, and they are
before the next record replaces the one before it. At the end, both publication
slots are durable before the note changes to 3. Then the file is cut to its
length, and the note is removed.

Whoever opens the file next completes an interrupted change, also to read it, if
the file is writable and still private to its owner. Otherwise, the result is
`RecoveryRequired`. The journal is a part of the file, so this also works after
the file was moved or copied, and through a hard link. A backup that is written
over the file replaces the journal too. An incomplete note means that the change
had not started or was done. It is removed after a check of all data. A damaged
journal is an integrity error that changes nothing, and `sac salvage` remains
available.

## Filesystem support

The syscall adapter supports macOS `F_PUNCHHOLE` and Linux
`FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE`; filesystem support is required.
It discards only complete 16 KiB allocation units strictly inside dead stored
payloads, preserving frame headers, locators and padding. Small dead frames can
be reusable without being punchable. Unsupported filesystems return an error;
there is no zero-writing fallback presented as disk reclamation. Other Unix
hosts can use compaction and reuse with punching disabled. Windows supports
ordinary native publication and replacement compaction on local NTFS. The
same-file maintenance APIs and their reader lease protocol require Unix.

## Recovery and reuse

Offline compaction validates physical frame ownership and the selected closure.
Frames slide in source order, patching physical child locators and preserving
canonical hashes. Recovery repeats the last batch and continues with the frames
after it, which are still at their source. Each frame is authenticated when it is
read. Both publication slots and trailers are rebuilt and synchronized before
truncation. A failed transaction must be resumed; do not continue using the
failed writer.

Online reclamation first inventories top-level frames and marks the closure of
the current root, both durable slots and registered pins. Only unmarked payloads
are punched. The writer maintains a bounded set of exact-size free-frame buckets
with offsets spilled to temporary storage. Subsequent kind-7 byte-object writes
can reuse those spans. Metadata and control frames append, preserving the
child-before-parent rule. Each reuse has its own durable full-frame redo record,
so a torn write cannot break the physical framing scanned by old readers. While a
reader is being admitted or validates the file, the writer appends instead. A
publication discards the free index; sweep again to rebuild it. A maintenance
operation rejects unpublished writes, including unpublished reused frames.

Sweep and reused-frame writes retire previously issued physical cache and
deferred rewrite capabilities. Acquire a fresh rewrite source immediately before
rewriting; resource builders do this automatically. Arbitrary retired object
references are outside the lifetime contract after reclamation. Retain a native
reader pin before sweeping if that root must stay usable.

Options enforce graph, source, output, elapsed preparation, memory and temporary
storage bounds. Memory requires at least 64 MiB, with fixed-size resident table
prefixes and a bounded redo/decoder workspace; existing caller-held views and
separate reader caches remain the caller's responsibility. Source accounting
reserves a conservative three passes. Temporary accounting includes plan,
spill tables and both redo records. Once a durable note exists,
recovery takes precedence over elapsed preparation limits. The reported journal
peak is an upper bound, not sampled physical disk use or total scratch I/O.

Allocated-byte statistics sample the open inode. Filesystems can release extra
EOF preallocation when the writer closes; the benchmark also records that state.
