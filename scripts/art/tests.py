# The chosen tests, their input overrides and time limits. Overrides only point a test at this VM (loopback,
# local copies of the test's own source files) or bound its run time; they never change what the test does.
SRC = "/opt/art/src"
LOCAL = "http://127.0.0.1:8000"

SELECTED = """T1003.007-1 T1003.008-1 T1003.008-3 T1003.008-5 T1016-3 T1018-12 T1027-1 T1027.001-1 T1027.004-3
T1033-2 T1036.003-2 T1036.005-1 T1037.004-3 T1040-1 T1040-12 T1046-1 T1053.002-2 T1053.003-1 T1053.003-2
T1053.003-3 T1053.003-4 T1053.006-1 T1056.001-3 T1057-1 T1059.004-1 T1059.004-2 T1059.004-9 T1059.004-12
T1059.004-14 T1059.004-16 T1059.006-4 T1070.003-1 T1070.003-5 T1070.003-7 T1070.004-1 T1070.004-3
T1070.006-2 T1082-3 T1082-25 T1087.001-1 T1098.004-1 T1105-27 T1136.001-1 T1136.001-6 T1140-5 T1140-10
T1222.002-1 T1222.002-9 T1486-4 T1489-7 T1496-1 T1543.002-1 T1546.004-2 T1546.004-4 T1546.005-1
T1546.005-5 T1546.018-3 T1548.001-1 T1548.001-3 T1548.001-7 T1548.001-9 T1548.003-3 T1552.001-3
T1552.003-1 T1552.004-2 T1552.004-3 T1556.003-1 T1560.001-7 T1560.001-9 T1564.001-1 T1569.003-2
T1569.003-5 T1571-2 T1574.006-1 T1574.006-2 T1685-4 T1685-62 T1686-18 T1690-1""".split()

OVERRIDES = {
    "T1027.004-3": {"input_file": SRC + "/T1027.004_src_T1027-004-test.c"},
    "T1040-1": {"interface": "lo"},
    "T1040-12": {"csource_path": SRC + "/T1040_src_linux_pcapdemo.c"},
    "T1046-1": {"host": "127.0.0.1"},
    "T1059.004-1": {"host": "127.0.0.1"},
    "T1059.004-12": {"remote_url": LOCAL + "/pipe-to-shell.sh"},
    "T1105-27": {"remote_url": LOCAL + "/atomic.sh"},
    "T1548.001-1": {"payload": SRC + "/T1548.001_src_hello.c"},
    "T1548.001-7": {"payload": SRC + "/T1548.001_src_cap.c"},
    "T1571-2": {"domain": "127.0.0.1"},
    "T1574.006-1": {"path_to_shared_library_source": SRC + "/T1574.006_src_Linux_T1574.006.c"},
    "T1574.006-2": {"path_to_shared_library_source": SRC + "/T1574.006_src_Linux_T1574.006.c"},
}

# Literal replacements for commands that hard-code a download instead of taking an input.
REPLACE = {
    "T1059.004-2": [("https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1059.004/src", LOCAL)],
}

# Seconds. Tests that never end by themselves or walk the whole disk.
TIMEOUTS = {"T1496-1": 10, "T1552.001-3": 45, "T1040-1": 8, "T1040-12": 10, "T1046-1": 90}

# Dependencies the harness builds itself before the window (the definition's own get_prereq is used otherwise).
PREREQ = {
    "T1027.001-1": "cp /bin/ls /tmp/evil-binary",
    "T1070.004-1": "mkdir -p /tmp/victim-files && touch /tmp/victim-files/T1070.004-test.txt",
    "T1070.004-3": "touch /tmp/victim-shred.txt",
    "T1070.006-2": "echo x > /tmp/T1070.006-modification.txt",
    "T1003.007-1": "echo '#!/bin/sh' > /tmp/T1003.007.sh",
    "T1027-1": "echo 'echo Hello from the Atomic Red Team && uname -v' | base64 > /tmp/encoded.dat",
    "T1040-12": "cc /opt/art/src/T1040_src_linux_pcapdemo.c -o /tmp/t1040_linux_pcapdemo",
    "T1070.003-1": "touch ~/.bash_history",
    "T1070.003-5": "touch ~/.bash_history",
    "T1222.002-1": "mkdir -p /tmp/AtomicRedTeam/atomics/T1222.002",
    "T1552.003-1": "printf 'ssh a@b\\n' >> ~/.bash_history",
    "T1552.004-2": "mkdir -p ~/.ssh && [ -f ~/.ssh/id_rsa ] || ssh-keygen -q -N '' -t rsa -f ~/.ssh/id_rsa",
    "T1552.004-3": "mkdir -p ~/.ssh && [ -f ~/.ssh/id_rsa ] || ssh-keygen -q -N '' -t rsa -f ~/.ssh/id_rsa",
    "T1560.001-7": "mkdir -p $HOME/$USERNAME && touch $HOME/$USERNAME/file1",
    "T1560.001-9": "mkdir -p /tmp/t1560 && cd /tmp/t1560 && touch a.data b.data c.data",
    "T1574.006-1": "gcc -shared -fPIC -o /tmp/T1574006.so /opt/art/src/T1574.006_src_Linux_T1574.006.c",
    "T1574.006-2": "gcc -shared -fPIC -o /tmp/T1574006.so /opt/art/src/T1574.006_src_Linux_T1574.006.c",
}

# Extra cleanup, run after the definition's own.
CLEANUP = {
    "T1003.007-1": "pkill -f 'sleep 30'; rm -f /tmp/T1003.007.sh",
    "T1053.002-2": "for j in $(atq | cut -f1); do atrm $j; done",
    "T1053.003-1": "crontab -r 2>/dev/null",
    "T1059.004-14": "pkill -f '^/bin/sh$' ",
    "T1059.004-16": "pkill -x busybox",
    "T1496-1": "pkill -x yes",
    "T1486-4": "rm -f /tmp/key.pem /tmp/pub.pem",
    "T1552.004-2": "rm -f /tmp/creds.txt",
    "T1686-18": "iptables-restore < /tmp/iptables.rules; rm -f /tmp/iptables.rules",
    "T1027.004-3": "rm -f a.out",
    "T1556.003-1": "true",
}
