#!/bin/sh

PATH=$PATH:/bin:/sbin:/usr/bin:/usr/sbin
MODE=$1

set_ssid_and_password()
{
	inifile="/mnt/mtd/mvconf/wifi.ini"

	ssid=`awk 'BEGIN {FS="="}/\[SOFTAP\]/{a=1} a==1&&$1~/apssid/{gsub(/\"/,"",$2);gsub(/\;.*/, "", $2);gsub(/^[[:blank:]]*/,"",$2);print $2}' $inifile`
	password=`awk 'BEGIN {FS="="}/\[SOFTAP\]/{a=1} a==1&&$1~/appwd/{gsub(/\"/,"",$2);gsub(/\;.*/, "", $2);gsub(/^[[:blank:]]*/,"",$2);print $2}' $inifile`
	#add by twj 20140506, AP default dispose
	if [ "$ssid" = "" ]
	then
		cp /etc/bak/reset/wifi.ini /mnt/yaffs/
		/etc/bak/reset/APname_preset.sh
		ssid=`awk 'BEGIN {FS="="}/\[SOFTAP\]/{a=1} a==1&&$1~/apssid/{gsub(/\"/,"",$2);gsub(/\;.*/, "", $2);gsub(/^[[:blank:]]*/,"",$2);print $2}' $inifile`
		password=`awk 'BEGIN {FS="="}/\[SOFTAP\]/{a=1} a==1&&$1~/appwd/{gsub(/\"/,"",$2);gsub(/\;.*/, "", $2);gsub(/^[[:blank:]]*/,"",$2);print $2}' $inifile`
	fi
	#add end
	/mnt/mtd/wificonf/device_save.sh all "$ssid" $password
	echo "ssid=$ssid password=$password"
	#ADD FIN
}


do_start () {
	echo "start wifi soft ap......"
	set_ssid_and_password
	hostapd /mnt/mtd/wificonf/hostapd.conf -B
	test -f /var/run/udhcpd.pid && rm -f /var/run/udhcpd.pid
	test -f /var/run/dhcpd.pid && rm -f /var/run/dhcpd.pid
	ifconfig wlan0 192.168.1.1 #for busybox
	route add default gw 192.168.1.1 #
	udhcpd /mnt/mtd/wificonf/udhcpd.conf #for busybox
	if [ -d "/sys/class/net/eth0" ]
    	then
	      ifconfig eth0 down
	      ifconfig eth0 up
	 fi
	#/etc/init.d/wifi_led.sh GPIO off
}

#do_stop () {
	#/mnt/mtd/wifi_stop.sh all
#}

do_restart () {
	echo "restart wifi soft ap......"
	#do_stop
	do_start
}

do_status () {
	echo "status wifi soft ap......"
}

case "$MODE" in
  start)
	do_start
	;;
  restart|reload|force-reload)
	do_restart
	;;
  stop)
	echo "no stop here"
	#do_stop
	;;
  status)
	do_status
	;;
  *)
	echo "Usage: $0 start|stop|restart|status"
	exit 3
	;;
esac

exit 0 
