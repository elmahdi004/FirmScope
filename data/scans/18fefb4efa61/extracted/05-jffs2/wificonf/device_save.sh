#!/bin/sh

#
### BEGIN INIT INFO
# File:				device_save.sh
# Brief:			Modify soft APs name and password
# Provides:          
# Required-Start:   $
# Required-Stop:
# Default-Start:     
# Default-Stop:
# Short-Description:
# Author:			gao_wangsheng
# Email: 			gao_wangsheng@anyka.oa
# Date:				2012-8-1
### END INIT INFO
#

#AP_FILE=hostapd.conf
AP_FILE=/mnt/mtd/wificonf/hostapd.conf
AP_NAME=$2
AP_PASSWORD=$3

save_name () {
	[ "$1" != "" ] || return 
	sh -c "sed -i 's/^ssid=.*/ssid=$1/' $AP_FILE"
}

save_password () {
	[ "$1" != "" ] || return 
	PASS=$1
	PASS=${PASS//\&/\\&}
	sh -c "sed -i 's/^wpa_passphrase=.*/wpa_passphrase=$PASS/' $AP_FILE"
}
#ADD MODE_SAVE BY TWJ
save_mode () {
	if [ "$AP_PASSWORD" != "" ]
	then 
		MODE=2
	else
		MODE=0
	fi
	sh -c "sed -i 's/^wpa=.*/wpa=$MODE/' $AP_FILE"
}
#ADD FIN
save_all () {
	save_name "$1"
	save_password $2
	save_mode 	#ADD BY TWJ
}

#
#main
#

case "$1" in
	name)
		save_name $AP_NAME
		;;
	password)
		save_password $AP_PASSWORD
		;;
	all)
		save_all "$AP_NAME" $AP_PASSWORD
		#ADD $AP_MODE BY TWJ
		;;
	*)
		echo "Usage: $0 name|password|all ..."
		exit -1
		;;
esac
	
exit 0


