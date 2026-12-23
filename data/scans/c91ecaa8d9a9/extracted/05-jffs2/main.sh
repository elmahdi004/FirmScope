#!/bin/sh

function get_partition_dev()
{
	mtdblockid=`cat /proc/mtd| grep "$1"| grep -E -o "mtd[0-9]+" | grep -E -o "[0-9]+"`
	if [ "$mtdblockid" != "" ];then
		echo "/dev/mtdblock$mtdblockid"
	else
		echo ""
	fi
}

#print kernel error default
echo 4 > /proc/sys/kernel/printk

echo "                     __                     "
echo "            _   ____ \/ ____  __            "
echo "     /\    | \ | |\ \  / /| |/ /    /\      "
echo "    /  \   |  \| | \ \/ / | ' /    /  \     "
echo "   / /\ \  | . ' |  \  /  |  <    / /\ \    "
echo "  / ____ \ | |\  |  |  |  | . \  / ____ \   "
echo " /_/    \_\|_| \_|  |__|  |_|\_\/_/    \_\  "
echo "                                            " 

#start syslogd & klogd, log rotated 3 files(132KB) to /var/log/messages
syslogd -D -n -O /var/log/messages -s 80 -b 2 & # -l prio
klogd -n & # -c prio

ifconfig lo 127.0.0.1

ifconfig eth0 up

dmesg > /tmp/start_message

## set min free reserve bytes
echo 2048 > /proc/sys/vm/min_free_kbytes

echo "/tmp/core_%e_%p_%t" > /proc/sys/kernel/core_pattern

insmod /usr/modules/ak_pwm_char.ko
insmod /usr/modules/ak_eth.ko
insmod /usr/modules/ak_i2c.ko
insmod /usr/modules/ak_pcm.ko
insmod /usr/modules/ak_ion.ko
insmod /usr/modules/ak_saradc.ko

insmod /usr/modules/mmc_core.ko
insmod /usr/modules/mmc_block.ko
insmod /usr/modules/ak_mci.ko
insmod /usr/modules/exfat.ko

insmod /usr/modules/ak_motor.ko

#/usr/sbin/screen.sh

# mount yaffs2 file-system.
# mount -t yaffs2 /dev/mtdblock9 /data
partition_data=`get_partition_dev DATA`
if [ "$partition_data" != "" ];then
	echo "/bin/mount -t yaffs2 $partition_data /data"
	/bin/mount -t yaffs2 $partition_data /data
fi

#start system service
#/usr/sbin/service.sh start &

/mnt/mtd/vg_boot.sh
