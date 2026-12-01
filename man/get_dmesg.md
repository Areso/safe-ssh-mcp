# get_dmesg

`get_dmesg(since=None)`

Collects dmesg log from a remote Linux host via SSH.

Reading the kernel log usually requires root: when the login user is not root,
the command is run through passwordless sudo or doas (sudo -n / doas -n).

Optional since limits it to recent messages: '30 min ago', '2 hours ago', 'today',
'yesterday' or 'YYYY-MM-DD HH:MM:SS'. It requires util-linux 2.37+ on the remote host;
on older hosts dmesg fails with an unrecognized option error - then call without since.
