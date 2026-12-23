#!/bin/sh
ABTM_CMD_FILE="/sys/module/atbm603x_wifi_usb/atbmfs/atbm_sys"
KEY_WORD="CHIP NAME"

if [ -e $ABTM_CMD_FILE ]; then
    grep -i "$KEY_WORD" "$ABTM_CMD_FILE"
else
    echo "can't find ABTM_CMD_FILE"
fi