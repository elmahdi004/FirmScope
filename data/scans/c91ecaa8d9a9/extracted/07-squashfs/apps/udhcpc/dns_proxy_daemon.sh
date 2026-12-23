#!/bin/sh
dns=$1
RESOLV_CONF=/tmp/resolv.conf

dns_group()
{
    if [ $1 -eq 1 ]; then
        # dns 1组 伊朗专用 测试
        echo "nameserver 46.245.81.68" >> $RESOLV_CONF
        echo "nameserver 47.243.90.7" >> $RESOLV_CONF
    else
        # dns 默认组 通用
        echo "nameserver 223.5.5.5" >> $RESOLV_CONF
        # echo "nameserver 119.29.29.29" >> $RESOLV_CONF
        echo "nameserver 8.8.8.8" >> $RESOLV_CONF
        # echo "nameserver 1.1.1.1" >> $RESOLV_CONF
    fi
}

while true
do
    killall -12 dns_proxy
    rm $RESOLV_CONF
    # 获取dns组配置
    dns_group_num=0
    dns_group=`awk '/dns_group=.*/' /mnt/mtd/mvconf/factory_const.ini`
    dns_group_tmp=${dns_group##*=}
    if [ -z $dns_group_tmp ]; then
        # 获取三层配置产测层的值
        dns_group=`awk '/dns_group=.*/' /mnt/mtd/mvconf/default/factory_cfg.ini`
        dns_group_tmp=${dns_group##*=}
        if [ -z $dns_group_tmp ]; then
            dns_group=`awk '/dns_group=.*/' /mnt/mtd/mvconf/default/firmware_cfg.ini`
            dns_group_tmp=${dns_group##*=}
        fi
    fi
    if [ ! -z $dns_group_tmp ]; then
        dns_group_num=${dns_group_tmp}
    fi
    # 保留原始分配dns 部分地区dns组不需要该dns
    #cp /etc/resolv.conf > /tmp/resolv.conf
    if [ $dns_group_num -ne 1 ]; then
        for i in $dns
        do
            echo nameserver $i >> $RESOLV_CONF
        done
    fi
    # 追加指定备用dns
    dns_group $dns_group_num
    # cat /mvs/apps/udhcpc/resolv.conf >> $RESOLV_CONF
    # 全局代理
    echo "nameserver 127.0.0.1" > /etc/resolv.conf
    /mvs/apps/udhcpc/dns_proxy $RESOLV_CONF 6000
    if [ $? -eq 0 ]
    then
        exit 0
    fi
    sleep 2
done