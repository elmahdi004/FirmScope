#!/bin/sh

hostname 

echo 1024 > /proc/sys/vm/min_free_kbytes

#=================================================

debug=0

#=================================================

/mnt/mtd/idcheck.sh

if [ -f "/mnt/mtd/wifi_need_preset" ]
then
	rm /mnt/mtd/wifi_need_preset
	/etc/bak/reset/APname_preset.sh
fi

ifconfig lo 127.0.0.1 up

#syssv

if [ ! -f "/mnt/mtd/debug" ]
then
	ulimit -s 1024
	/mvs/apps/system_call_server &
	/mvs/apps/mv_watchdog &
	/mvs/apps/recorder &
	/mvs/apps/log_upload &
fi

#try prerun
/mnt/mtd/try_prerun.sh
