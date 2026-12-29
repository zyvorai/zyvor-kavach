#!/bin/bash
# Lays out /opt/art in the VM and blocks every new outbound connection that is not loopback.
set -eu
# ART_SRC: a directory in the VM holding atomics-untrusted/, scripts/, bpfobj/ and the kavach binary.
H=${ART_SRC:?set ART_SRC}
rm -rf /opt/art && mkdir -p /opt/art/atomics /opt/art/src /opt/art/www /opt/art/scripts /opt/art/bpfobj
cp $H/atomics-untrusted/*.yaml /opt/art/atomics/
cp $H/atomics-untrusted/src/* /opt/art/src/
mkdir -p /opt/art/atomics/T1546.005/src && cp /opt/art/src/T1546.005_src_echo-art-fish.sh /opt/art/atomics/T1546.005/src/echo-art-fish.sh
cp /opt/art/src/T1105_src_atomic.sh /opt/art/www/atomic.sh
cp /opt/art/src/T1059.004_src_echo-art-fish.sh /opt/art/www/echo-art-fish.sh
cp /opt/art/src/T1059.004_src_pipe-to-shell.sh /opt/art/www/pipe-to-shell.sh
cp $H/scripts/*.py /opt/art/scripts/
cp $H/bpfobj/*.o /opt/art/bpfobj/
cp $H/kavach /opt/art/kavach && chmod 755 /opt/art/kavach
chmod -R a+rX /opt/art
# ART_BLOCK_UIDS (for example "0, 1001"): block only these accounts, on a machine that must stay reachable for others,
# such as a CI runner. Unset, every account is blocked.
ONLY=${ART_BLOCK_UIDS:+meta skuid != \{ $ART_BLOCK_UIDS \} accept}
nft -f - <<NFT
table inet artblock
delete table inet artblock
table inet artblock {
  chain out {
    type filter hook output priority 0; policy accept;
    oifname "lo" accept
    ct state established,related accept
    $ONLY
    counter reject
  }
}
NFT
