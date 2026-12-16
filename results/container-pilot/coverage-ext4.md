Kernel 6.18.44-fc-v2641, filesystem ext2/ext3

| write path | file changed | ebpf | fanotify | inotify |
|---|---|---|---|---|
| write | yes | seen+pid | seen+pid | seen |
| pwrite | yes | seen+pid | seen+pid | seen |
| writev | yes | seen+pid | seen+pid | seen |
| mmap | yes | seen+pid | seen+pid | seen |
| mmap_hold | yes | seen+pid | MISSED | MISSED |
| odirect | yes | seen+pid | seen+pid | seen |
| io_uring | yes | seen+pid | seen+pid | seen |
| copy_file_range | yes | seen+pid | seen+pid | seen |
| sendfile | yes | seen+pid | seen+pid | seen |
| splice | yes | seen+pid | seen+pid | seen |
| truncate | yes | seen+pid | MISSED | seen |
| fallocate | yes | seen+pid | seen+pid | seen |

- ebpf: saw 12 of 12 paths, knew the process for 12
- fanotify: saw 10 of 12 paths, knew the process for 10
- inotify: saw 11 of 12 paths, knew the process for 0
