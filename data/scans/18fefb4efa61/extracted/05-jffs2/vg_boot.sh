#!/bin/sh

mount_video()
{
	if [ $1 -eq 2 ]; then
		/sbin/insmod /usr/modules/ak_isp.ko flip_drop_frames=5 chgfps_drop_frames=5 multi_cis_switch=1
		echo "install mipi_switch sensor modules"
		if [ -f "/tmp/sensor_sc2331" ]; then
			echo "install sensor_sc2331"
			/sbin/insmod /mvs/modules/sensor_sc2331.ko addr0=0x32 addr1=0x30
		elif [ -f "/tmp/sensor_sc1346" ]; then
			echo "install sensor_sc1346"
			/sbin/insmod /mvs/modules/sensor_sc1346.ko addr0=0x32 addr1=0x31
		else
			echo "install sensor_sc2336(or unknown)"
			/sbin/insmod /mvs/modules/sensor_sc2336.ko addr0=0x32 addr1=0x30
		fi
	else
		/sbin/insmod /usr/modules/ak_isp.ko flip_drop_frames=4 chgfps_drop_frames=4
		echo "install mipi sensor modules"
		/sbin/insmod /mvs/modules/sensor_mis2006.ko check_id=1
		/sbin/insmod /mvs/modules/sensor_mis2008.ko check_id=1
		/sbin/insmod /mvs/modules/sensor_sc2336.ko check_id=1
		/sbin/insmod /mvs/modules/sensor_sc2331.ko check_id=1
		/sbin/insmod /mvs/modules/sensor_sc1346.ko check_id=1
		/sbin/insmod /mvs/modules/sensor_gc3003.ko check_id=1
	fi
	# venc
	/sbin/insmod /usr/modules/ak_venc_adapter.ko
	/sbin/insmod /usr/modules/ak_venc_bridge.ko
}

LD_LIBRARY_PATH=/lib:/usr/lib:/mvs/lib:/mvs/isp_lib:/ext/lib:$LD_LIBRARY_PATH
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/mvs/apps:$PATH
export LD_LIBRARY_PATH PATH
/mvs/apps/mvak_rsid
# 有三层时优先判断factory_cfg.ini 其次是firmware_cfg.ini 最后再读原文件名
if [ -f /mnt/mtd/mvconf/default/factory_cfg.ini ]; then
	senser_config=`awk '/video_dev_num=.*/' /mnt/mtd/mvconf/default/factory_cfg.ini`
elif [ -f /mnt/mtd/mvconf/default/firmware_cfg.ini ]; then
	senser_config=`awk '/video_dev_num=.*/' /mnt/mtd/mvconf/default/firmware_cfg.ini`
else
	senser_config=`awk '/video_dev_num=.*/' /mnt/mtd/mvconf/factory_const.ini`
fi
senser_number=${senser_config##*=}
mount_video $senser_number

# /mvs/apps/gpio_ctrl 4 w 0
/mvs/apps/recorder -wifi_p
/usr/sbin/lte4g_drv.sh insmod

/mnt/mtd/nvipcstart.sh

if [ -f "/ext/apps/extstart.sh" ]
then
	/ext/apps/extstart.sh
fi
