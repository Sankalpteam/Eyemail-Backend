"""Where a mailbox's mail lives: R2, in a shape that survives two devices at once.

The mail body is written once and never changed. A month's bodies sit together in a pack
file, and a small headers index says where each mail starts in that pack. Every change to
a mail (read, star, move, delete) is appended to the device's own event file, so two
devices never write the same key. Compaction folds those events into a new version of the
headers index and then deletes them.
"""
