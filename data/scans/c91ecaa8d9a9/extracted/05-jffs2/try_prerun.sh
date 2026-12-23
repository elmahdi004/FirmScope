#!/bin/sh

if [ ! -d "/usr/bin" ] || [ ! -d "/mvs/apps" ]
then
        if [ -b "/dev/mmcblk0p1" ] 
        then
                mount /dev/mmcblk0p1 /mnt/sdcard                
        elif [ -b "/dev/mmcblk0" ]
        then
                mount /dev/mmcblk0 /mnt/sdcard
        fi        
        
        if [ -f "/mnt/sdcard/update_record" ]
        then
                rm -f /mnt/sdcard/update_record
        fi

    # prerun
    echo "### prerun start ###"
    cp /mnt/mtd/prerun /tmp/prerun
    chmod +x /tmp/prerun
    /tmp/prerun
    echo "### prerun  exit ###"
fi