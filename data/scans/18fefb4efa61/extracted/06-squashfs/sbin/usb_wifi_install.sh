#! /bin/sh
### BEGIN INIT INFO
# File:				rtl8188.sh
# Provides:         driver install/uninstall, operate as station/ap 
# Required-Start:   $
# Required-Stop:
# Default-Start:     
# Default-Stop:
# Short-Description: rtl8188 wifi script
# Author:			
# Email: 			
# Date:				2020-02-28
### END INIT INFO

PATH=$PATH:/bin:/sbin:/usr/bin:/usr/sbin
MODE=$1
usage()
{
	echo "Usage: $0 MODE"
	echo "       MODE:	install | uninstall "
	echo "       		install 	Install usb && wireless driver module"
	echo "       		uninstall	Uninstall usb && wireless deiver module"
}

driver_install()
{
	insmod /usr/modules/usb-common.ko
	insmod /usr/modules/usbcore.ko
	insmod /usr/modules/ak_hcd.ko cpu_mode=1
	# 优先使用ext路径下的cfg80211 有依赖
	if [ -f /ext/modules/cfg80211.ko ]
	then
		insmod /ext/modules/cfg80211.ko
	elif [ -f /usr/modules/cfg80211.ko ]
	then
		insmod /usr/modules/cfg80211.ko
	fi 
	if [ -f /ext/modules/mac80211.ko ]
	then
		insmod /ext/modules/mac80211.ko
	elif [ -f /usr/modules/mac80211.ko ]
	then
		insmod /usr/modules/mac80211.ko
	fi 
}

driver_uninstall()
{
	rmmod mac80211
	rmmod cfg80211
	rmmod ak_hcd
	rmmod usbcore
	rmmod usb-common
}

####### main
case "$MODE" in
	install)
		driver_install
		;;
	uninstall)
		driver_uninstall
		;;
	*)
		usage
		;;
esac
exit 0



