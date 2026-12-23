# !/bin/sh

MODE=$1

usage()
{
	echo "Usage: $0 MODE"
	echo "       MODE:	insmod | uninstall "
	echo "       		insmod 	Install usb && lte4g driver module"
	echo "       		rmmod	Uninstall usb && lte4g deiver module"
}

driver_install()
{
	/usr/sbin/usb_wifi_install.sh install
    insmod /ext/modules/mii.ko
    insmod /ext/modules/usbnet.ko
    insmod /ext/modules/cdc_ether.ko
    insmod /ext/modules/rndis_host.ko
    insmod /ext/modules/cdc-acm.ko
    insmod /ext/modules/usbserial.ko
    insmod /ext/modules/usb_wwan.ko
    insmod /ext/modules/option.ko
    touch /tmp/lte4g_drv_insmod
}

driver_uninstall()
{
    rmmod -f option
    rmmod -f usb_wwan
    rmmod -f usbserial
    rmmod -f cdc-acm
    rmmod -f rndis_host
    rmmod -f cdc_ether
    rmmod -f usbnet
    rmmod -f mii
	/usr/sbin/usb_wifi_install.sh uninstall
    rm -f /tmp/lte4g_drv_insmod
}

####### main
case "$MODE" in
	insmod)
		driver_install
		;;
	rmmod)
		driver_uninstall
		;;
	*)
		usage
		;;
esac
exit 0
