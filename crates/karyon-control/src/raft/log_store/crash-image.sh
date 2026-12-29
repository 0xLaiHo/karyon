# Invoked only in a private mount namespace and a fresh temporary directory.
set -euo pipefail
[[ -n ${KARYON_TEST_WAL_CRASH_CHILD:-} && $# == 3 && "$2" == --exact ]]
mkdir image
cd image
# Keep ext4's periodic journal commit outside the capture window.
mkdir live replay
truncate -s 64M disk.img
mkfs.ext4 -q -F -E lazy_itable_init=0,lazy_journal_init=0 disk.img
mount -o loop,noatime,commit=600 disk.img live
status=0
(cd live && exec "$@") || status=$?
test "$status" = 137
# No sync, clean shutdown or unmount before taking the raw backing image.
cp --reflink=never disk.img cut.img
umount live
e2fsck -fp cut.img || test "$?" = 1
mount -o loop cut.img replay
cp -a replay/wal ..
umount replay
