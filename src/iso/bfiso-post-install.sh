#!/bin/bash

###############################################################################
#
# Copyright 2024 NVIDIA Corporation
#
# Permission is hereby granted, free of charge, to any person obtaining a copy of
# this software and associated documentation files (the "Software"), to deal in
# the Software without restriction, including without limitation the rights to
# use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
# the Software, and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
# FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
# COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
# IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
#
###############################################################################

PATH="/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin:/opt/mellanox/scripts"

NIC_FW_UPDATE_DONE=0
FORCE_NIC_FW_UPDATE=${FORCE_NIC_FW_UPDATE:-"no"}
NIC_FW_RESET=${NIC_FW_RESET:-"yes"}
FORCE_NIC_FW_RESET=${FORCE_NIC_FW_RESET:-"no"}
NIC_FW_RESET_REQUIRED=0
NIC_FW_FOUND=0
FW_UPDATER=/opt/mellanox/mlnx-fw-updater/mlnx_fw_updater.pl
FW_DIR=/opt/mellanox/mlnx-fw-updater/firmware/
PROVIDED_NIC_FW_VERSION=""
SET_EXT4_JOURNAL_DATA=${SET_EXT4_JOURNAL_DATA:-"yes"}

# Enable mlx5_core async probe on BF-4 (default: no)
ENABLE_MLX5_ASYNC_PROBE=${ENABLE_MLX5_ASYNC_PROBE:-"no"}

distro="Ubuntu"
logfile=${distro}.installation.log
LOG=/root/$logfile

rshimlog=$(which bfrshlog 2> /dev/null)
RC=0
err_msg=""
export LC_ALL=C

# Check once whether this is a BlueField-1/2/3 platform (rshim logging supported)
if (lspci -nD 2> /dev/null | grep -q 15b3:a2d[26c]); then
    BF_HAS_RSHIM=1
fi

rlog()
{
    if [ -n "$BF_HAS_RSHIM" ]; then
        msg=$(echo "$*" | sed 's/INFO://;s/ERROR:/ERR/;s/WARNING:/WARN/')
        if [ -n "$rshimlog" ]; then
            $rshimlog "$msg" || true
        fi
    fi
}

ilog()
{
    msg="[$(date +%H:%M:%S)] $*"
    echo "$msg" >> $LOG
    echo "$msg" > /dev/ttyAMA0
    echo "$msg" > /dev/hvc0
}

log()
{
    ilog "$*"
    rlog "$*"
}

is_cmx()
{
	# CMX images ship /etc/nvidia/platform.conf with NVIDIA_PLATFORM=CMX
	grep -qs '^NVIDIA_PLATFORM=CMX$' /etc/nvidia/platform.conf
}

is_bf4()
{
        # Check if the device is a BF4
        if [ "$(lspci -nD 2> /dev/null | grep -w "15b3:a2df" | awk '{print $1}' | head -1)" != "" ]; then
                return 0
        fi

        return 1
}

if [ ! -e /etc/udev/rules.d/92-oob_net.rules ]; then
	cat > /etc/udev/rules.d/92-oob_net.rules << 'EOF'
SUBSYSTEM=="net", ACTION=="add", DEVPATH=="/devices/platform/MLNXBF17:00/net/e*", NAME="oob_net0", RUN+="/sbin/sysctl -w net.ipv4.conf.oob_net0.arp_notify=1"
SUBSYSTEM=="net", ACTION=="add", DRIVERS=="virtio_net", PROGRAM="/bin/sh -c 'lspci -vv | grep -wq SimX'", NAME="oob_net0", RUN+="/sbin/sysctl -w net.ipv4.conf.oob_net0.arp_notify=1"
SUBSYSTEM=="net", ACTION=="add", DRIVERS=="lan743x", NAME="oob_net0", RUN+="/sbin/sysctl -w net.ipv4.conf.oob_net0.arp_notify=1"

# CMX: the Vera OS OOB port is a Realtek RTL8153 USB 1GbE NIC [0bda:8153] on
# the SMM. Match the USB vendor/product ID rather than the driver, so the name
# is the same whether r8152 or the generic cdc_ncm/cdc_ether driver binds it.
# Applies only when bf-release reports CMX in /etc/nvidia/platform.conf, so a
# USB-Ethernet dongle on any other platform is not renamed.
SUBSYSTEM!="net", GOTO="oob_net_cmx_end"
ACTION!="add", GOTO="oob_net_cmx_end"
TEST!="/etc/nvidia/platform.conf", GOTO="oob_net_cmx_end"
IMPORT{file}="/etc/nvidia/platform.conf"
ENV{NVIDIA_PLATFORM}!="CMX", GOTO="oob_net_cmx_end"
SUBSYSTEMS=="usb", ATTRS{idVendor}=="0bda", ATTRS{idProduct}=="8153", NAME="oob_net0", RUN+="/sbin/sysctl -w net.ipv4.conf.oob_net0.arp_notify=1"
LABEL="oob_net_cmx_end"
EOF
fi

if ! is_bf4; then
	modprobe nls_iso8859-1
	modprobe sdhci-of-dwcmshc
	modprobe dw_mmc-bluefield
	modprobe mlxbf_tmfifo
	modprobe gpio_mlxbf3
	modprobe mlxbf_gige
	modprobe -a ipmi_msghandler ipmi_devintf i2c-mlxbf
	modprobe ipmb_host slave_add=0x10
	echo ipmb-host 0x1011 > /sys/bus/i2c/devices/i2c-1/new_device
	modprobe -a mlx5_ib mlxfw ib_umad
	modprobe nvme
	modprobe mlxbf_bootctl
	modprobe sbsa_gwdt
	sleep 5
fi

ilog "Starting mst:"
ilog "$(mst start)"

#
# Check PXE installation
#
if [ ! -e /tmp/bfpxe.done ]; then touch /tmp/bfpxe.done; bfpxe; fi


if [ -e /etc/bf.cfg ]; then
    log "INFO: Found bf.cfg"
    if ( bash -n /etc/bf.cfg ); then
        . /etc/bf.cfg
    else
        log "INFO: Invalid bf.cfg"
    fi
fi

fspath=$(readlink -f "$(dirname $0)")

# Root is mounted; infer filesystem type unless bf.cfg (or env) set ROOTFS.
ROOTFS=${ROOTFS:-$(findmnt -n -o FSTYPE / 2>/dev/null)}
ROOTFS=${ROOTFS:-ext4}

export cx_pcidev=$(lspci -nD 2> /dev/null | grep 15b3:a2d[26cf] | awk '{print $1}' | head -1)
export flint_dev=$cx_pcidev

export FLINT=mstflint
if [ ! -x /usr/bin/mstflint ]; then
	FLINT=flint
fi

is_SecureBoot=0
if (mokutil --sb-state 2>&1 | grep -q "SecureBoot enabled"); then
        is_SecureBoot=1
fi

# Print the fwctl device (/dev/fwctl/fwctlN) of PCI function $1, e.g.
# 0000:03:00.0. MFT PRM tools (flint, mlxconfig, mlxreg) work over fwctl under
# Secure Boot without "mst start" and the MST kernel modules. mlxfwreset does
# not support fwctl yet, so fw_reset_dev() still uses the MST device.
get_fwctl_dev()
{
	local pcidev=$1
	local f

	[ -n "$pcidev" ] || return 1
	command -v flint > /dev/null 2>&1 || return 1
	[ -d /sys/class/fwctl ] || modprobe -q mlx5_fwctl 2> /dev/null
	for f in /sys/class/fwctl/fwctl*; do
		[ -e "$f/device" ] || continue
		# fwctlN/device is the PCI function itself (e.g.
		# /sys/devices/pci0002:00/0002:00:00.0/0002:01:00.0). Also accept
		# an auxiliary device under the PCI function.
		local fdev=$(readlink -f "$f/device")
		case "$fdev" in
		*/"$pcidev"|*/"$pcidev"/*) ;;
		*) continue ;;
		esac
		if [ -c "/dev/fwctl/${f##*/}" ]; then
			echo "/dev/fwctl/${f##*/}"
			return 0
		fi
	done
	return 1
}

# Secure Boot blocks direct PCI access. Prefer the fwctl device, which needs
# no "mst start"; fall back to the MST device.
fwctl_dev=""
if [ $is_SecureBoot -eq 1 ]; then
	fwctl_dev=$(get_fwctl_dev $cx_pcidev)
fi
if [ -n "${fwctl_dev}" ]; then
	export flint_dev=${fwctl_dev}
	export FLINT=flint
elif [ $is_SecureBoot -eq 1 ]; then
        mst_dev=$(/bin/ls -1 /dev/mst/mt*_pciconf0 2> /dev/null)
        if [ ! -n "${mst_dev}" ]; then
                mst start > /dev/null 2>&1
        fi
        flint_dev=$(/bin/ls -1 /dev/mst/mt*_pciconf0 2> /dev/null)
        # MST may be unavailable. Fall back to the PCI device.
        flint_dev=${flint_dev:-$cx_pcidev}
        FLINT=flint
fi

export dpu_part_number=$($FLINT -d $flint_dev q full | grep "Part Number:" | awk '{print $NF}')

cx_dev_id=$(lspci -nD -s ${cx_pcidev} 2> /dev/null | awk -F ':' '{print strtonum("0x" $NF)}')
pciids=$(lspci -nD 2> /dev/null | grep 15b3:a2d[26cf] | awk '{print $1}')
dpu_part_number=$($FLINT -d $flint_dev q full | grep "Part Number:" | awk '{print $NF}')
PSID=$($FLINT -d $flint_dev q | grep PSID | awk '{print $NF}')
if [ -z "${PSID}" ]; then
	# Direct PCI access may be blocked (e.g. SecureBoot without MST).
	# Retry on the MST device.
	mst_dev=$(/bin/ls -1 /dev/mst/mt*_pciconf0 2> /dev/null)
	if [ -z "${mst_dev}" ]; then
		mst start > /dev/null 2>&1
		mst_dev=$(/bin/ls -1 /dev/mst/mt*_pciconf0 2> /dev/null)
	fi
	if [ -n "${mst_dev}" ]; then
		flint_dev=${mst_dev}
		FLINT=flint
		dpu_part_number=${dpu_part_number:-$($FLINT -d $flint_dev q full | grep "Part Number:" | awk '{print $NF}')}
		PSID=$($FLINT -d $flint_dev q | grep PSID | awk '{print $NF}')
	fi
fi

UPDATE_ATF_UEFI=${UPDATE_ATF_UEFI:-"yes"}
UPDATE_DPU_OS=${UPDATE_DPU_OS:-"yes"}
WITH_NIC_FW_UPDATE=${WITH_NIC_FW_UPDATE:-"yes"}
NIC_FW_UPDATE_PASSED=0
DHCP_CLASS_ID=${PXE_DHCP_CLASS_ID:-""}
DHCP_CLASS_ID_OOB=${DHCP_CLASS_ID_OOB:-"NVIDIA/BF/OOB"}
DHCP_CLASS_ID_DP=${DHCP_CLASS_ID_DP:-"NVIDIA/BF/DP"}
# 00:00:16:47 represents the IANA-assigned Enterprise Number for NVIDIA (5703 in decimal) NVIDIA/BF/OOB
DHCP_CLASS_ID_OOB_IPV6=${DHCP_CLASS_ID_OOB_IPV6:-"00:00:16:47:00:0d:4E:56:49:44:49:41:2F:42:46:2F:4F:4F:42"}
# 00:00:16:47 represents the IANA-assigned Enterprise Number for NVIDIA (5703 in decimal) NVIDIA/BF/DP
DHCP_CLASS_ID_DP_IPV6=${DHCP_CLASS_ID_DP_IPV6:-"00:00:16:47:00:0c:4E:56:49:44:49:41:2f:42:46:2f:44:50"}
FACTORY_DEFAULT_DHCP_BEHAVIOR=${FACTORY_DEFAULT_DHCP_BEHAVIOR:-"true"}

if [ "${FACTORY_DEFAULT_DHCP_BEHAVIOR}" == "true" ]; then
    # Set factory defaults
    DHCP_CLASS_ID="NVIDIA/BF/PXE"
    DHCP_CLASS_ID_OOB="NVIDIA/BF/OOB"
    DHCP_CLASS_ID_DP="NVIDIA/BF/DP"
    DHCP_CLASS_ID_OOB_IPV6="00:00:16:47:00:0d:4E:56:49:44:49:41:2F:42:46:2F:4F:4F:42"
    DHCP_CLASS_ID_DP_IPV6="00:00:16:47:00:0c:4E:56:49:44:49:41:2f:42:46:2f:44:50"
fi

# Get the local (inbox) NVMe device on BlueField.
# On JBOF systems, multiple external NVMe drives are connected via a PCIe
# switch with longer PCI topology paths. The local NVMe is directly attached
# to the SoC root complex and has the shortest PCI device path (fewest hops).
# Falls back to the traditional sort-by-name if sysfs paths are unavailable.
get_local_nvme()
{
    local shortest=""
    local min_depth=999
    for ctrl in /sys/class/nvme/nvme*; do
        [ -e "$ctrl/device" ] || continue
        local devpath=$(readlink -f "$ctrl/device")
        local depth=$(echo "$devpath" | grep -o "0000:" | wc -l)
        if [ "$depth" -lt "$min_depth" ]; then
            min_depth=$depth
            shortest=$(basename "$ctrl")
        fi
    done
    if [ -n "$shortest" ] && [ -b "/dev/${shortest}n1" ]; then
        echo "${shortest}n1"
    else
        echo "$(cd /sys/block; /bin/ls -1d nvme* 2>/dev/null | sort -V | tail -1)"
    fi
}

default_device=/dev/mmcblk0
if [ -b /dev/nvme0n1 ]; then
    default_device="/dev/$(get_local_nvme)"
fi
device=${device:-"$default_device"}
BOOT_PARTITION=${device}p1
ROOT_PARTITION=${device}p2

save_log()
{
cat >> $LOG << EOF

########################## DMESG ##########################
$(dmesg -x)
EOF
	sync
	for pw in $(grep "PASSWORD=" $LOG | cut -d '=' -f 2 | sed 's/["'\'']//'g)
	do
		sed -i -e "s,$pw,xxxxxx,g" $LOG
	done
	sync
}

function_exists()
{
	declare -f -F "$1" > /dev/null
	return $?
}

configure_target_os()
{
	memtotal=$(awk '/MemTotal/ {print $2}' /proc/meminfo)
	if [ $memtotal -gt 16000000 ]; then
		sed -i -r -e "s/(net.netfilter.nf_conntrack_max).*/\1 = 1000000/" /usr/lib/sysctl.d/90-bluefield.conf
	fi

	# Password policy
	apt install -y libpam-pwquality
	sed -i -r -e "s/# minlen =.*/minlen = 12/" /etc/security/pwquality.conf
	sed -i -e '/use_authtok/ipassword\trequired\t\t\tpam_pwhistory.so  remember=3' /etc/pam.d/common-password
	sed -i -r -e "s/# silent/silent/;s/# deny.*/deny = 10/;s/# unlock_time.*/unlock_time = 600/" /etc/security/faillock.conf

	perl -ni -e 'print unless /PasswordAuthentication no/' /etc/ssh/sshd_config
	echo "PasswordAuthentication yes" >> /etc/ssh/sshd_config
	echo "PermitRootLogin yes" >> /etc/ssh/sshd_config

	# Update HW-dependant files
	if (lspci -n -d 15b3: | grep -wq 'a2d2'); then
		# BlueField-1
		ln -snf snap_rpc_init_bf1.conf /etc/mlnx_snap/snap_rpc_init.conf
	elif (lspci -n -d 15b3: | grep -wq 'a2d6'); then
		# BlueField-2
		ln -snf snap_rpc_init_bf2.conf /etc/mlnx_snap/snap_rpc_init.conf
	elif (lspci -n -d 15b3: | grep -wq 'a2dc'); then
		# BlueField-3
		apt remove -y --purge mlnx-snap || true
	elif (lspci -n -d 15b3: | grep -wq 'a2df'); then
		# BlueField-4
		apt remove -y --purge mlnx-snap || true
	fi

	pciid=$(echo $pciids | awk '{print $1}' | head -1)
	if [ -e /usr/sbin/mlnx_snap_check_emulation.sh ]; then
		sed -r -i -e "s@(NVME_SF_ECPF_DEV=).*@\1${pciid}@" /usr/sbin/mlnx_snap_check_emulation.sh
	fi

	case "${PSID}" in
		MT_0000000634)
		sed -r -i -e 's@(EXTRA_ARGS=).*@\1"--mem-size 1200"@' /etc/default/mlnx_snap
		;;
		MT_0000000667|MT_0000000698)
		/bin/systemctl disable lldpad.service
		/bin/systemctl disable lldpad.socket
		perl -ni -e "print unless /controller_nvme_namespace_attach/" /etc/mlnx_snap/snap_rpc_init_bf2.conf
		sed -r -i -e "s@(controller_nvme_create.*)@\1 -c /etc/mlnx_snap/mlnx_snap.json.example@" /etc/mlnx_snap/snap_rpc_init_bf2.conf
		sed -r -i -e 's@(CPU_MASK=).*@\10xff@' \
			      -e 's@.*RDMAV_FORK_SAFE=.*@RDMAV_FORK_SAFE=1@' \
			      -e 's@.*RDMAV_HUGEPAGES_SAFE=.*@RDMAV_HUGEPAGES_SAFE=1@' \
				  -e 's@.*NVME_FW_SUPP=.*@NVME_FW_SUPP=1@' \
				  -e 's@.*NVME_FW_UPDATE_PERSISTENT_LOCATION=.*@NVME_FW_UPDATE_PERSISTENT_LOCATION=/common@' \
				  /etc/default/mlnx_snap
		perl -ni -e "print unless /rpc_server/" /etc/mlnx_snap/mlnx_snap.json.example
		sed -i -e '/"ctrl": {/a\'$'\n''        "rpc_server": "/var/tmp/spdk.sock",' /etc/mlnx_snap/mlnx_snap.json.example
		sed -r -i -e 's@("max_namespaces":).*([a-zA-Z0-9]+)@\1 30@' \
				  -e 's@("quirks":).*([a-zA-Z0-9]+)@\1 0x8@' \
				  /etc/mlnx_snap/mlnx_snap.json.example
		sed -i -e "s/bdev_nvme_set_options.*/bdev_nvme_set_options --bdev-retry-count 10 --transport-retry-count 7 --transport-ack-timeout 0 --timeout-us 0 --timeout-admin-us 0 --action-on-timeout none --reconnect-delay-sec 10 --ctrlr-loss-timeout-sec -1 --fast-io-fail-timeout-sec 0/" /etc/mlnx_snap/spdk_rpc_init.conf

	cat >> /lib/udev/mlnx_bf_udev << EOF

# RoCE configuration
case "\$1" in
        p0|p1)
        mlnx_qos -i \$1 --trust dscp
        echo 106 > /sys/class/infiniband/mlx5_\${1/p/}/tc/1/traffic_class
        cma_roce_tos -d mlx5_\${1/p/} -t 106
        ;;
esac
EOF
		sed -i -e "s/dns=default/dns=none/" /etc/NetworkManager/conf.d/45-mlnx-dns.conf
		;;
	esac

	sed -i -r -e "s/^(MACAddressPolicy.*)/# \1/" /usr/lib/systemd/network/99-default.link

	# openibd to support MLNX_OFED drivers coming with Canonical's deb
	sed -i -e "s/FORCE_MODE=.*/FORCE_MODE=yes/" /etc/infiniband/openib.conf

	if is_bf4; then
		echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-h2g-routing.conf
	fi
	/bin/rm -f /etc/ssh/sshd_config.d/60-cloudimg-settings.conf
	/bin/rm -f /etc/default/grub.d/50-cloudimg-settings.cfg

	cat > /etc/hosts << EOF
127.0.0.1       localhost.localdomain   localhost
::1             localhost6.localdomain6 localhost6

# The following lines are desirable for IPv6 capable hosts
::1     localhost ip6-localhost ip6-loopback
fe00::0 ip6-localnet
ff02::1 ip6-allnodes
ff02::2 ip6-allrouters
ff02::3 ip6-allhosts
EOF

	# Remove /etc/hostname to get hostname from DHCP server
	/bin/rm -f /etc/hostname

} # End of configure_target_os

get_sf_netdev_name()
{
	# Derive the predictable SF netdev name from a PCI device address and SF index.
	# BF3 (single domain 0000): enp<bus>s<slot>f<func>s<sf>
	# BF4 (multi-domain):       enP<domain>p<bus>s<slot>f<func>S<sf>
	local pciid=$1
	local sf_index=${2:-0}
	local domain bus slot func

	domain=$(echo $pciid | awk -F: '{print $1}')
	bus=$(echo $pciid | awk -F: '{print $2}')
	slot=$(echo $pciid | awk -F'[:.]' '{print $3}')
	func=$(echo $pciid | awk -F'[:.]' '{print $4}')

	# Strip leading zeros for the naming scheme
	local bus_dec=$((16#$bus))
	local domain_dec=$((16#$domain))
	local slot_dec=$((16#$slot))
	local func_dec=$((16#$func))

	if [ $domain_dec -eq 0 ]; then
		# Single domain (BF3 and earlier): enp<bus>s<slot>f<func>s<sf>
		echo "enp${bus_dec}s${slot_dec}f${func_dec}s${sf_index}"
	else
		# Multi-domain (BF4): enP<domain>p<bus>s<slot>f<func>S<sf>
		echo "enP${domain_dec}p${bus_dec}s${slot_dec}f${func_dec}S${sf_index}"
	fi
}

configure_network()
{
	ilog "Configure network for SF interfaces:"
	local all_pci_devs=$(lspci -nD 2> /dev/null | grep 15b3:a2d[26cf] | awk '{print $1}')

	if [ -z "$all_pci_devs" ]; then
		ilog "No network interfaces found"
		return
	fi

	# Determine which PCI devices have SFs.
	# BF4 (multi-domain): multiple PCI functions per domain but only function 0
	#   per domain has an SF (e.g. 0002:01:00.0 and 0006:01:00.0).
	# BF3 and earlier (single domain 0000): each PCI function has an SF
	#   (e.g. 0000:03:00.0 and 0000:03:00.1).
	local sf_pci_devs=""
	if is_bf4; then
		local -A seen_domains
		for pciid in $all_pci_devs; do
			local domain="${pciid%%:*}"
			if [ -z "${seen_domains[$domain]:-}" ]; then
				seen_domains[$domain]=1
				sf_pci_devs="${sf_pci_devs} ${pciid}"
			fi
		done
	else
		sf_pci_devs="$all_pci_devs"
	fi
	sf_pci_devs=$(echo $sf_pci_devs)

	local num_ports=$(echo "$sf_pci_devs" | wc -w)
	if [ $num_ports -lt 1 ]; then
		ilog "No network interfaces found"
		return
	fi

	local port=0
	for pciid in $sf_pci_devs; do
		interface=$(get_sf_netdev_name $pciid 0)
		ilog "Configuring network interface $((port + 1)) ($interface) for PCI device $pciid"
		if [ -d /etc/sysconfig/network-scripts/ ]; then
			cat > /etc/sysconfig/network-scripts/ifcfg-${interface} << EOF
NAME="${interface}"
DEVICE="${interface}"
NM_CONTROLLED="no"
DEVTIMEOUT=30
PEERDNS="yes"
ONBOOT="yes"
BOOTPROTO="dhcp"
TYPE=Ethernet
EOF
			chmod 600 /etc/sysconfig/network-scripts/ifcfg-${interface}
			ilog "Created configuration for network interface ${interface}: /etc/sysconfig/network-scripts/ifcfg-${interface}"
		elif [ -d /etc/netplan/ ]; then
			cat > /etc/netplan/60-mlnx-${port}.yaml << EOF
network:
  version: 2
  ethernets:
    ${interface}:
      renderer: networkd
      dhcp4: 'true'
EOF
			chmod 600 /etc/netplan/60-mlnx-${port}.yaml
			ilog "Created configuration for network interface ${interface}: /etc/netplan/60-mlnx-${port}.yaml"
		elif [ -d /etc/network/interfaces.d/ ]; then
			cat > /etc/network/interfaces.d/${interface} << EOF
auto ${interface}
iface ${interface} inet dhcp
EOF
			chmod 600 /etc/network/interfaces.d/${interface}
			ilog "Created configuration for network interface ${interface}: /etc/network/interfaces.d/${interface}"
		else
			ilog "Unknown network configuration environment"
			return 1
		fi
		port=$((port + 1))
	done

	if [ $num_ports -eq 1 ]; then
		ilog "Removing configuration for the second network interface on one port devices"
		# Clean up BF3-style names
		if [ -f /etc/sysconfig/network-scripts/ifcfg-enp3s0f1s0 ]; then
			/bin/rm -f /etc/sysconfig/network-scripts/ifcfg-enp3s0f1s0
			ilog "Removed configuration for network interface enp3s0f1s0: /etc/sysconfig/network-scripts/ifcfg-enp3s0f1s0"
		fi
		if [ -f /etc/network/interfaces.d/enp3s0f1s0 ]; then
			/bin/rm -f /etc/network/interfaces.d/enp3s0f1s0
			ilog "Removed configuration for network interface enp3s0f1s0: /etc/network/interfaces.d/enp3s0f1s0"
		fi
		if [ -f /etc/netplan/60-mlnx-1.yaml ]; then
			/bin/rm -f /etc/netplan/60-mlnx-1.yaml
			ilog "Removed configuration for network interface: /etc/netplan/60-mlnx-1.yaml"
		fi
	fi

	if [ -f /etc/netplan/60-mlnx.yaml ]; then
		/bin/rm -f /etc/netplan/60-mlnx.yaml
		ilog "Removed deprectated configuration file: /etc/netplan/60-mlnx.yaml"
	fi

	# CMX has no DPU BMC and no NODNIC host link: no nodnic0 or vlan4040
	if is_bf4 && ! is_cmx; then
		cat > /etc/netplan/70-nodnic-h2g.yaml << 'EOF'
network:
  version: 2
  renderer: networkd
  ethernets:
    # NODNIC Host-to-Grace interface (CX9 PCIe network emulation)
    # Interface name may vary — check with: ip link | grep nodnic
    # or identify by driver: ethtool -i <iface> → driver: mlx5_core (NODNIC PF)
    nodnic0:
      addresses:
        - "192.168.100.2/30"
      nameservers:
        addresses:
        - "192.168.100.1"
      dhcp4: false
      routes:
        - to: "192.168.240.0/29"
          via: "192.168.100.1"
          metric: 1025
EOF
		chmod 600 /etc/netplan/70-nodnic-h2g.yaml

		cat > /etc/netplan/71-vlan4040.yaml << 'EOF'
network:
  version: 2
  renderer: networkd
  ethernets:
    oob_net0:
      dhcp4: true
  vlans:
    vlan4040:
      id: 4040
      link: oob_net0
      addresses:
        - "192.168.240.2/29"
      dhcp4: false
EOF
		chmod 600 /etc/netplan/71-vlan4040.yaml
	fi
	return 0
}

configure_dhcp()
{
	ilog "Configure dhcp:"
	mkdir -p /etc/dhcp
	cat >> /etc/dhcp/dhclient.conf << EOF
send vendor-class-identifier "$DHCP_CLASS_ID_DP";
interface "oob_net0" {
  send vendor-class-identifier "$DHCP_CLASS_ID_OOB";
}
EOF

    cat >> /etc/dhcp/dhclient6.conf << EOF
option dhcp6.vendor-opts code 16 = string;
send dhcp6.vendor-opts $DHCP_CLASS_ID_DP_IPV6;

interface "oob_net0" {
  send dhcp6.vendor-opts $DHCP_CLASS_ID_OOB_IPV6;
}
EOF

if [[ "X$ENABLE_SFC_HBN" == "Xyes" || "X$ENABLE_BR_HBN" == "Xyes" ]]; then
    cat >> /etc/dhcp/dhclient.conf << EOF

interface "mgmt" {
  send vendor-class-identifier "$DHCP_CLASS_ID_OOB";
}
EOF
    cat >> /etc/dhcp/dhclient6.conf << EOF
interface "mgmt" {
  send dhcp6.vendor-opts $DHCP_CLASS_ID_OOB_IPV6;
}
EOF
fi

if [ -e /etc/dhcpcd.conf ]; then
	if ! (grep -q "^noipv4ll" /etc/dhcpcd.conf); then
		cat >> /etc/dhcpcd.conf << EOF

# Disable IPv4 Link-Local
noipv4ll
EOF
	fi
fi
}

update_efi_bootmgr()
{
	ilog "Adding $distro boot entry:"
	efivars_mount=0
	if [ ! -d /sys/firmware/efi/efivars ]; then
		mount -t efivarfs none /sys/firmware/efi/efivars
		efivars_mount=1
	fi

	UBUNTU_CODENAME=$(grep ^ID= /etc/os-release | cut -d '=' -f 2)
	NEXT_OS_IMAGE=0

	if efibootmgr | grep ${UBUNTU_CODENAME}; then
		efibootmgr -b "$(efibootmgr | grep ${UBUNTU_CODENAME} | cut -c 5-8)" -B > /dev/null 2>&1
	fi
	ilog "$(efibootmgr -c -d $device -p $((1 + 2*$NEXT_OS_IMAGE)) -L ${UBUNTU_CODENAME}${NEXT_OS_IMAGE} -l '\EFI\ubuntu\shimaa64.efi')"

	if ! (efibootmgr | grep ${UBUNTU_CODENAME}); then
		log "ERROR: Failed to add ${UBUNTU_CODENAME}${NEXT_OS_IMAGE} boot entry. Retrying..."
		ilog "efibootmgr -c -d $device -p $((1 + 2*$NEXT_OS_IMAGE)) -L ${UBUNTU_CODENAME}${NEXT_OS_IMAGE} -l '\EFI\ubuntu\shimaa64.efi'"
		if ! (efibootmgr | grep ${UBUNTU_CODENAME}); then
			bfbootmgr --cleanall > /dev/null 2>&1
			efibootmgr -c -d "$device" -p $((1 + 2*$NEXT_OS_IMAGE)) -L ${UBUNTU_CODENAME}${NEXT_OS_IMAGE} -l "\EFI\ubuntu\shimaa64.efi" > /dev/null 2>&1
			if ! (efibootmgr | grep ${UBUNTU_CODENAME}); then
				log "ERROR: Failed to add ${UBUNTU_CODENAME}${NEXT_OS_IMAGE} boot entry."
			fi
		fi
	fi

	if [ $efivars_mount -eq 1 ]; then
		umount /sys/firmware/efi/efivars
	fi
}

configure_services()
{
	if (lspci -nD 2> /dev/null | grep -q 15b3:a2d[26c]); then
		# Enable serial console services on BlueField-1/2/3 only,
		# where ttyAMA0, ttyAMA1, and hvc0 interfaces are present.
		# BF-1: 15b3:a2d2, BF-2: 15b3:a2d6, BF-3: 15b3:a2dc
		ilog "$(/bin/systemctl enable serial-getty@ttyAMA0.service > /dev/null 2>&1)"
		ilog "$(/bin/systemctl enable serial-getty@ttyAMA1.service > /dev/null 2>&1)"
		ilog "$(/bin/systemctl enable serial-getty@hvc0.service > /dev/null 2>&1)"
	fi
	ilog "$(/bin/systemctl disable mlx-regex.service > /dev/null 2>&1)"
	ilog "$(/bin/systemctl disable NetworkManager.service > /dev/null 2>&1)"
	ilog "$(/bin/systemctl disable NetworkManager-wait-online.service > /dev/null 2>&1)"
	ilog "$(/bin/systemctl enable networking.service > /dev/null 2>&1)"
	ilog "$(/bin/systemctl enable mlnx_snap.service > /dev/null 2>&1)"
	ilog "$(/bin/systemctl enable acpid.service > /dev/null 2>&1)"
	ilog "$(/bin/systemctl enable mlx-openipmi.service > /dev/null 2>&1)"
	if is_bf4; then ACTION=disable; else ACTION=enable; fi; ilog "$(/bin/systemctl $ACTION mlx_ipmid.service > /dev/null 2>&1)"
	ilog "$(/bin/systemctl enable set_emu_param.service > /dev/null 2>&1)"
	if is_bf4; then
		ilog "$(/bin/systemctl disable bfvcheck.service > /dev/null 2>&1)"
		ilog "$(/bin/systemctl disable bfup.service > /dev/null 2>&1)"
	else
		ilog "$(/bin/systemctl enable bfvcheck.service > /dev/null 2>&1)"
		ilog "$(/bin/systemctl enable bfup.service > /dev/null 2>&1)"
	fi
	ilog "$(/bin/systemctl disable openvswitch-ipsec > /dev/null 2>&1)"
	ilog "$(/bin/systemctl disable srp_daemon.service > /dev/null 2>&1)"
	ilog "$(/bin/systemctl disable ibacm.service > /dev/null 2>&1)"
	ilog "$(/bin/systemctl disable opensmd.service > /dev/null 2>&1)"
	ilog "$(/bin/systemctl disable unattended-upgrades.service > /dev/null 2>&1)"
	ilog "$(/bin/systemctl disable apt-daily-upgrade.timer > /dev/null 2>&1)"
	ilog "$(/bin/systemctl disable apt-daily.timer > /dev/null 2>&1)"
	ilog "$(/bin/systemctl disable apt-daily.service > /dev/null 2>&1)"
	ilog "$(/bin/systemctl disable docker.service > /dev/null 2>&1)"
	ilog "$(/bin/systemctl disable docker.socket > /dev/null 2>&1)"
	ilog "$(/bin/systemctl disable kubelet.service > /dev/null 2>&1)"
	ilog "$(/bin/systemctl disable containerd.service > /dev/null 2>&1)"
	ilog "$(/bin/systemctl disable ModemManager.service > /dev/null 2>&1)"
}

stage_sfc_hbn_install()
{
	ilog "Stage deferred SFC-HBN install"
	ARG_PORT0=""
	ARG_PORT1=""
	# initial sfc parameters
	if ! [ -z "${NUM_VFs_PHYS_PORT0}" ]; then
		ARG_PORT0="--ecpf0 "${NUM_VFs_PHYS_PORT0}
	fi
	if ! [ -z "${NUM_VFs_PHYS_PORT1}" ]; then
		ARG_PORT1="--ecpf1 "${NUM_VFs_PHYS_PORT1}
	fi
	# configurable sf/vf mapping
	HBN_UPLINKS=${HBN_UPLINKS:-"p0,p1"}
	HBN_REPS=${HBN_REPS:-"c1pf0,c1pf1"}
	HBN_DPU_SFS=${HBN_DPU_SFS:-"pf0dpu1,pf0dpu3"}
	# generic steering bridge mapping
	if ! [ -z "${BR_HBN_UPLINKS-x}" ]; then
		BR_HBN_UPLINKS=${BR_HBN_UPLINKS:-"$HBN_UPLINKS"}
	fi
	if ! [ -z "${BR_HBN_REPS-x}" ]; then
		BR_HBN_REPS=${BR_HBN_REPS:-"$HBN_REPS"}
	fi
	if ! [ -z "${BR_HBN_SFS-x}" ]; then
		BR_HBN_SFS=${BR_HBN_SFS:-"$HBN_DPU_SFS"}
	fi
	BR_SFC_UPLINKS=${BR_SFC_UPLINKS:-""}
	BR_SFC_REPS=${BR_SFC_REPS:-""}
	BR_SFC_SFS=${BR_SFC_SFS:-""}
	BR_HBN_SFC_PATCH_PORTS=${BR_HBN_SFC_PATCH_PORTS:-""}
	LINK_PROPAGATION=${LINK_PROPAGATION:-""}
	ENABLE_BR_SFC=${ENABLE_BR_SFC:-""}
	ENABLE_BR_SFC_DEFAULT_FLOWS=${ENABLE_BR_SFC_DEFAULT_FLOWS:-""}
	HUGEPAGE_SIZE=${HUGEPAGE_SIZE:-""}
	HUGEPAGE_COUNT=${HUGEPAGE_COUNT:-""}
	HBN_PROFILE=${HBN_PROFILE:-"default"}
	CLOUD_OPTION=${CLOUD_OPTION:-""}
	HBN_IFNAME_WAIT_TIMEOUT=${HBN_IFNAME_WAIT_TIMEOUT:-300}
	HBN_IFNAME_WAIT_INTERVAL=${HBN_IFNAME_WAIT_INTERVAL:-10}
	BR_HBN_VF_GROUPS=${BR_HBN_VF_GROUPS:-"c1pf0:0-13"}
	BR_SFC_VF_GROUPS=${BR_SFC_VF_GROUPS:-""}

	log "INFO: Staging deferred SFC-HBN install"
	mkdir -p /var/lib/sfc-hbn
	cat > /etc/mellanox/sfc-hbn-deferred-install.env <<EOF
BR_HBN_UPLINKS="${BR_HBN_UPLINKS}"
BR_HBN_REPS="${BR_HBN_REPS}"
BR_HBN_SFS="${BR_HBN_SFS}"
BR_SFC_UPLINKS="${BR_SFC_UPLINKS}"
BR_SFC_REPS="${BR_SFC_REPS}"
BR_SFC_SFS="${BR_SFC_SFS}"
BR_HBN_SFC_PATCH_PORTS="${BR_HBN_SFC_PATCH_PORTS}"
LINK_PROPAGATION="${LINK_PROPAGATION}"
ENABLE_BR_SFC="${ENABLE_BR_SFC}"
ENABLE_BR_SFC_DEFAULT_FLOWS="${ENABLE_BR_SFC_DEFAULT_FLOWS}"
HUGEPAGE_SIZE="${HUGEPAGE_SIZE}"
HUGEPAGE_COUNT="${HUGEPAGE_COUNT}"
CLOUD_OPTION="${CLOUD_OPTION}"
HBN_PROFILE="${HBN_PROFILE}"
HBN_IFNAME_WAIT_TIMEOUT="${HBN_IFNAME_WAIT_TIMEOUT}"
HBN_IFNAME_WAIT_INTERVAL="${HBN_IFNAME_WAIT_INTERVAL}"
BR_HBN_VF_GROUPS="${BR_HBN_VF_GROUPS}"
BR_SFC_VF_GROUPS="${BR_SFC_VF_GROUPS}"
HBN_UPLINKS="${HBN_UPLINKS}"
HBN_REPS="${HBN_REPS}"
HBN_DPU_SFS="${HBN_DPU_SFS}"
ARG_PORT0="${ARG_PORT0}"
ARG_PORT1="${ARG_PORT1}"
EOF

	log "INFO: Staged SFC HBN environment for deferred install"
	ilog "BR_HBN_UPLINKS=${BR_HBN_UPLINKS} BR_HBN_REPS=${BR_HBN_REPS} BR_HBN_SFS=${BR_HBN_SFS} BR_SFC_UPLINKS=${BR_SFC_UPLINKS} BR_SFC_REPS=${BR_SFC_REPS} BR_SFC_SFS=${BR_SFC_SFS} BR_HBN_SFC_PATCH_PORTS=${BR_HBN_SFC_PATCH_PORTS} LINK_PROPAGATION=${LINK_PROPAGATION} ENABLE_BR_SFC=${ENABLE_BR_SFC} ENABLE_BR_SFC_DEFAULT_FLOWS=${ENABLE_BR_SFC_DEFAULT_FLOWS} HUGEPAGE_SIZE=${HUGEPAGE_SIZE} HUGEPAGE_COUNT=${HUGEPAGE_COUNT} CLOUD_OPTION=${CLOUD_OPTION} HBN_PROFILE=${HBN_PROFILE} HBN_IFNAME_WAIT_TIMEOUT=${HBN_IFNAME_WAIT_TIMEOUT} HBN_IFNAME_WAIT_INTERVAL=${HBN_IFNAME_WAIT_INTERVAL} BR_HBN_VF_GROUPS=${BR_HBN_VF_GROUPS} BR_SFC_VF_GROUPS=${BR_SFC_VF_GROUPS} ARG_PORT0=${ARG_PORT0} ARG_PORT1=${ARG_PORT1}"

	mkdir -p /var/lib/sfc-hbn
	touch /var/lib/sfc-hbn/install-pending

	# Block SSH so users cannot log in to a half-configured system. Best
	# effort: provisioning-install.sh below re-arranges SSH itself
	# (configure_ssh, mgmt VRF) so it can come up early on first boot while
	# install.sh is still wiring.
	systemctl stop ssh.socket ssh.service >/dev/null 2>&1 || true
	systemctl disable ssh.socket ssh.service >/dev/null 2>&1 || true

	# Arm the deferred one-shot. The unit is already installed at
	# /etc/systemd/system/sfc-hbn-deferred-install.service by the sfc-hbn package.
	systemctl enable sfc-hbn-deferred-install.service

	# Drop the default sfnum-0 SFs staged by configure_sfs(): without the
	# post-install reboot they would linger next to the SFs that install.sh creates.
	: > /etc/mellanox/mlnx-sf.conf

	# Run provisioning-install.sh in the chroot now so the post-install power cycle applies
	# the reboot-requiring configuration. provisioning-done records success;
	# without it the first-boot install.sh aborts.
	log "INFO: Running SFC-HBN provisioning install (provisioning-install.sh)"
	if BR_HBN_UPLINKS="${BR_HBN_UPLINKS}" BR_HBN_REPS="${BR_HBN_REPS}" BR_HBN_SFS="${BR_HBN_SFS}" \
		BR_SFC_UPLINKS="${BR_SFC_UPLINKS}" BR_SFC_REPS="${BR_SFC_REPS}" BR_SFC_SFS="${BR_SFC_SFS}" \
		BR_HBN_SFC_PATCH_PORTS="${BR_HBN_SFC_PATCH_PORTS}" LINK_PROPAGATION="${LINK_PROPAGATION}" \
		ENABLE_BR_SFC="${ENABLE_BR_SFC}" ENABLE_BR_SFC_DEFAULT_FLOWS="${ENABLE_BR_SFC_DEFAULT_FLOWS}" \
		CLOUD_OPTION="${CLOUD_OPTION}" HBN_PROFILE="${HBN_PROFILE}" HBN_IFNAME_WAIT_TIMEOUT="${HBN_IFNAME_WAIT_TIMEOUT}" \
		HBN_IFNAME_WAIT_INTERVAL="${HBN_IFNAME_WAIT_INTERVAL}" BR_HBN_VF_GROUPS="${BR_HBN_VF_GROUPS}" \
		BR_SFC_VF_GROUPS="${BR_SFC_VF_GROUPS}" \
		/opt/mellanox/sfc-hbn/provisioning-install.sh ${ARG_PORT0} ${ARG_PORT1} >> $LOG 2>&1; then
		touch /var/lib/sfc-hbn/provisioning-done
		log "INFO: SFC-HBN provisioning install (provisioning-install.sh) completed"
	else
		rc=$?
		RC=$((RC+rc))
		err_msg="SFC-HBN provisioning install (provisioning-install.sh) failed"
        log "ERROR: SFC-HBN provisioning install (provisioning-install.sh) failed with rc=$rc; see /var/log/sfc-install.log on the target"
	fi

	# SFC-HBN configures tmfifo_net0, oob_net0 and the mgmt VRF with its own
	# /etc/systemd/network/25-* files. systemd-networkd uses the first
	# matching file in lexical order, so the bf-release defaults for the same
	# interfaces would take precedence. Remove them so HBN uses its own
	# configuration.
	remove_hbn_overridden_networkd
}

# Remove the bf-release systemd-networkd files for the interfaces that SFC-HBN
# configures itself. Only files whose HBN replacement exists are removed.
remove_hbn_overridden_networkd()
{
	local pair
	local hbn_file
	local bf_file

	for pair in \
		25-tmfifo-net0.network:00-tmfifo.network \
		25-oob-net0.network:02-oob.network \
		25-mgmt.network:03-mgmt.network \
		25-mgmt.netdev:03-mgmt.netdev
	do
		hbn_file=/etc/systemd/network/${pair%%:*}
		bf_file=/usr/lib/systemd/network/${pair##*:}
		if [ -e "$hbn_file" ] && [ -e "$bf_file" ]; then
			ilog "Removing $bf_file: overridden by SFC-HBN $hbn_file"
			/bin/rm -f "$bf_file"
		fi
	done

	# BlueField-4: 02-oob.network also attached vlan4040 to oob_net0. It
	# connects the DPU OS and the host (through nodnic0) to the DPU BMC, so
	# keep it by extending the HBN oob_net0 configuration with a drop-in.
	# CMX has no DPU BMC, so no vlan4040 there.
	if (lspci -n -d 15b3: | grep -wq 'a2df') && ! is_cmx && \
	   [ -e /etc/systemd/network/25-oob-net0.network ]; then
		ilog "BlueField-4: attaching vlan4040 to oob_net0 for DPU BMC access"
		mkdir -p /etc/systemd/network/25-oob-net0.network.d
		cat > /etc/systemd/network/25-oob-net0.network.d/50-vlan4040.conf << EOF
[Network]
VLAN=vlan4040
EOF
	fi
}

create_initramfs()
{
	kver=$(uname -r)
	if [ ! -d /lib/modules/$kver ]; then
		kver=$(/bin/ls -1 /lib/modules/ | tail -1)
	fi

	ilog "Updating $distro initramfs"
	initrd=$(cd /boot; /bin/ls -1 initrd.img-* | tail -1 | sed -e "s/.old-dkms//")
	ilog "$(dracut --force --add-drivers "mlxbf-bootctl sdhci-of-dwcmshc mlxbf-tmfifo dw_mmc-bluefield mlx5_core mlx5_ib mlxfw ib_umad nvme sbsa_gwdt gpio-mlxbf2 gpio-mlxbf3 mlxbf-gige pinctrl-mlxbf3 8021q" --gzip /boot/$initrd ${kver} 2>&1)"
}

configure_grub()
{
	ilog "Configure grub:"
	if [ -n "${grub_admin_PASSWORD}" ]; then
		sed -i -r -e "s/(password_pbkdf2 admin).*/\1 ${grub_admin_PASSWORD}/" /etc/grub.d/40_custom
	fi

	bootarg=""
	redfish_osarg="$(bfcfg --dump-osarg 2> /dev/null)"
	if [ -n "$redfish_osarg" ]; then
		bootarg="$bootarg $redfish_osarg"
	fi

	if (lscpu 2>&1 | grep -wq Grace); then
		async_probe=""
		if [ "${ENABLE_MLX5_ASYNC_PROBE}" = "yes" ]; then
			async_probe=" driver_async_probe=mlx5_core"
		fi
		sed -i -e "s@GRUB_CMDLINE_LINUX=.*@GRUB_CMDLINE_LINUX=\"rw crashkernel=1024M $bootarg keep_bootcon earlycon modprobe.blacklist=mlx5_core,mlx5_ib selinux=0 iommu.passthrough=1${async_probe}\"@" /etc/default/grub
	else
		sed -i -e "s@GRUB_CMDLINE_LINUX=.*@GRUB_CMDLINE_LINUX=\"rw crashkernel=1024M $bootarg console=hvc0 console=ttyAMA0 earlycon=pl011,0x01000000 modprobe.blacklist=mlx5_core,mlx5_ib selinux=0 iommu.passthrough=1\"@" /etc/default/grub
	fi

	if (grep -q MLNXBF33 /sys/firmware/acpi/tables/SSDT*); then
		# BlueField-3
		sed -i -e "s/0x01000000/0x13010000/g" /etc/default/grub
	fi

	if (lspci -vv | grep -wq SimX); then
		# Remove earlycon from grub parameters on SimX
		sed -i -r -e 's/earlycon=[^ ]* //g' /etc/default/grub
	fi

	# Grub password
	echo 'set superusers="admin"' >> /etc/grub.d/40_custom; \
	echo 'password_pbkdf2 admin grub.pbkdf2.sha512.10000.5EB1FF92FDD89BDAF3395174282C77430656A6DBEC1F9289D5F5DAD17811AD0E2196D0E49B49EF31C21972669D180713E265BB2D1D4452B2EA9C7413C3471C53.F533423479EE7465785CC2C79B637BDF77004B5CC16C1DDE806BCEA50BF411DE04DFCCE42279E2E1F605459F1ABA3A0928CE9271F2C84E7FE7BF575DC22935B1' >> /etc/grub.d/40_custom
	sed -i -e "s@'gnulinux-simple-\$boot_device_id'@'gnulinux-simple-\$boot_device_id' --unrestricted@" \
	       -e "s@'gnulinux-\$version-\$type-\$boot_device_id'@'gnulinux-\$version-\$type-\$boot_device_id' --users ''@" /etc/grub.d/10_linux

	ilog "Creating GRUB configuration"
	ilog "$(/usr/sbin/grub-install ${device})"
	ilog "$(/usr/sbin/grub-mkconfig -o /boot/grub/grub.cfg)"
	ilog "$(/usr/sbin/grub-set-default 0)"
}

configure_rootfs()
{
	if [[ "X$ROOTFS" == "Xext4" && "X$SET_EXT4_JOURNAL_DATA" == "Xyes" ]]; then
		log "INFO: Setting EXT4 root filesystem journal data mode on ${ROOT_PARTITION}"
		output=$(tune2fs -o journal_data "${ROOT_PARTITION}" 2>&1)
		rc=$?
		ilog "$output"
		if [ $rc -ne 0 ]; then
			ilog "ERROR: Failed to set EXT4 root filesystem journal data mode on ${ROOT_PARTITION}"
			RC=$((RC+rc))
		fi
	fi
}

reset_machine_id()
{
	# The live installer boots with a fixed machine-id that is baked into the
	# ISO image, and subiquity copies the live /etc/machine-id into the target.
	# Empty both files so that systemd generates a unique id on the first boot.
	log "INFO: Reset /etc/machine-id, a unique id is generated on the first boot"
	rm -f /var/lib/dbus/machine-id /etc/machine-id
	touch /var/lib/dbus/machine-id /etc/machine-id
}

set_root_password()
{
	if [ -n "${ubuntu_PASSWORD}" ]; then
		log "INFO: Changing the default password for user ubuntu"
		perl -ni -e "if(/^users:/../^runcmd/) {
						next unless m{^runcmd};
		print q@users:
  - name: ubuntu
    lock_passwd: False
    groups: adm, audio, cdrom, dialout, dip, floppy, lxd, netdev, plugdev, sudo, video
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    passwd: $ubuntu_PASSWORD
@;
		print } else {print}" /var/lib/cloud/seed/nocloud-net/user-data
	else
		perl -ni -e "print unless /plain_text_passwd/" /var/lib/cloud/seed/nocloud-net/user-data
	fi
}

update_atf_uefi()
{
	if function_exists pre_update_atf_uefi; then
		log "INFO: Running pre_update_atf_uefi from bf.cfg"
		pre_update_atf_uefi
	fi

	UPDATE_BOOT=${UPDATE_BOOT:-1}
	if [ $UPDATE_BOOT -eq 1 ]; then
		ilog "Updating ATF/UEFI:"
		ilog "$(bfrec --bootctl || true)"
		if [ -e /lib/firmware/mellanox/boot/capsule/boot_update2.cap ]; then
			ilog "$(bfrec --capsule /lib/firmware/mellanox/boot/capsule/boot_update2.cap)"
		fi

		if [ -e /lib/firmware/mellanox/boot/capsule/efi_sbkeysync.cap ]; then
			ilog "$(bfrec --capsule /lib/firmware/mellanox/boot/capsule/efi_sbkeysync.cap)"
		fi
		umount /efi_system_partition
	fi

	if function_exists post_update_atf_uefi; then
		log "INFO: Running post_update_atf_uefi from bf.cfg"
		post_update_atf_uefi
	fi
}

running_nic_fw()
{
	$FLINT -d $flint_dev q 2>&1 | grep -w 'FW Version:' | awk '{print $NF}'
}

provided_nic_fw()
{
	if [ ! -z "${PSID}" ]; then
		PROVIDED_NIC_FW_VERSION=$(${FW_DIR}/mlxfwmanager_sriov_dis_aarch64_${cx_dev_id} --list 2> /dev/null | grep -w "${PSID}" | awk '{print $4}')
		echo $PROVIDED_NIC_FW_VERSION
	fi
}

is_nic_fw_update_required()
{
	local running
	local provided

	if [ "${FORCE_NIC_FW_UPDATE}" == "yes" ]; then
		log "INFO: FORCE_NIC_FW_UPDATE is set."
		return 0
	fi

	running=$(running_nic_fw)
	provided=$(provided_nic_fw)

	# Skip only when both versions are known and equal. An empty version
	# means the query failed (e.g. empty PSID or inaccessible device), so
	# the update is attempted rather than silently skipped.
	if [[ -z "$running" || -z "$provided" ]]; then
		log "WARNING: Cannot compare NIC Firmware versions (running: ${running:-unknown}, provided: ${provided:-unknown}, PSID: ${PSID:-unknown}, device: ${flint_dev:-unknown}). Attempting NIC Firmware update."
		return 0
	fi

	if [ "$running" == "$provided" ]; then
		log "INFO: Installed NIC Firmware is the same as provided (${running}). Skipping NIC Firmware update."
		return 1
	fi
	return 0
}

fw_update()
{
	if [[ -x ${FW_UPDATER} && -d ${FW_DIR} ]]; then
		NIC_FW_FOUND=1
	fi

	if [ $NIC_FW_FOUND -eq 1 ]; then
		# Check if firmware image was already updated on flash
		if ($FLINT -d $cx_pcidev q 2>&1 | grep -q 'FW Version(Running)'); then
			log "INFO: Reactivating previous firmware image on the NIC"
			ilog "$($FLINT -d $cx_pcidev ir)"
		fi

		if ! is_nic_fw_update_required; then
			return
		fi

		log "INFO: Updating NIC firmware..."
		${FW_UPDATER} --log /tmp/mlnx_fw_update.log -v \
			--force-fw-update \
			--fw-dir ${FW_DIR} > /tmp/mlnx_fw_update.out 2>&1
		rc=$?
		sync
		if [ -e /tmp/mlnx_fw_update.out ]; then
			cat /tmp/mlnx_fw_update.out > /dev/hvc0
			cat /tmp/mlnx_fw_update.out > /dev/ttyAMA0
			cat /tmp/mlnx_fw_update.out >> $LOG
		fi
		if [ -e /tmp/mlnx_fw_update.log ]; then
			cat /tmp/mlnx_fw_update.log > /dev/hvc0
			cat /tmp/mlnx_fw_update.log > /dev/ttyAMA0
			cat /tmp/mlnx_fw_update.log >> $LOG
		fi
		NIC_FW_UPDATE_DONE=1
		if [ $rc -ne 0 ] || (grep -q '\-E- Failed' /tmp/mlnx_fw_update.log); then
			NIC_FW_UPDATE_PASSED=0
			log "INFO: NIC firmware update failed"
			return 1
		else
			NIC_FW_UPDATE_PASSED=1
			log "INFO: NIC firmware update done: $(provided_nic_fw)"
			return 0
		fi
	else
		log "WARNING: NIC Firmware files were not found"
		return 1
	fi
}

# Return the device to pass to mlxfwreset.
# Prefer the MST device. MST may be unavailable, e.g. after "apt upgrade"
# installed the MST kernel module only for a new kernel that is not running
# yet. In that case fall back to the PCI device instead of failing the
# reset capability query.
fw_reset_dev()
{
	local dev

	dev=$(/bin/ls -1 /dev/mst/mt*_pciconf0 2> /dev/null | head -1)
	if [ -z "$dev" ]; then
		mst start > /dev/null 2>&1
		dev=$(/bin/ls -1 /dev/mst/mt*_pciconf0 2> /dev/null | head -1)
	fi
	if [ -z "$dev" ]; then
		dev=$cx_pcidev
	fi
	echo "$dev"
}

fw_reset()
{
	local reset_dev
	local query

	/sbin/modprobe -a mlx5_core ib_umad

	reset_dev=$(fw_reset_dev)
	if [ -z "$reset_dev" ]; then
		log "INFO: NIC device was not found. Host power cycle is required"
		return
	fi
	ilog "NIC Firmware reset device: $reset_dev"

	MLXFWRESET_TIMEOUT=${MLXFWRESET_TIMEOUT:-180}
	if (mlxfwreset -d $reset_dev q 2>&1 | grep live-Patch | grep -qw "\-Supported"); then
		log "INFO: Live Patch NIC Firmware reset is supported."
		msg=$(mlxfwreset -d $reset_dev -y -l 0 r 2>&1)
		if [ $? -ne 0 ]; then
			log "INFO: Live Patch NIC Firmware reset failed."
			log "INFO: $msg"
			if [ "$FORCE_NIC_FW_RESET" != "yes" ]; then
				return
			fi
		else
			log "INFO: Live Patch NIC Firmware reset done"
			return
		fi
	else
		if [ "$LFWP" == "yes" ]; then
			log "INFO: Live Patch NIC Firmware reset is not supported."
			if [ "$FORCE_NIC_FW_RESET" != "yes" ]; then
				return
			fi
		fi
	fi
	SECONDS=0
	while true
	do
		query=$(mlxfwreset -d $reset_dev q 2>&1)
		if (echo "$query" | grep -w "Driver is the owner" | grep -qw "\-Supported"); then
			break
		fi
		if [ $SECONDS -gt $MLXFWRESET_TIMEOUT ]; then
			if (echo "$query" | grep -qw "Driver is the owner"); then
				log "INFO: NIC Firmware reset is not supported. Host power cycle is required"
			else
				log "INFO: Failed to query NIC Firmware reset capability on $reset_dev. Host power cycle is required"
			fi
			ilog "$query"
			return
		fi
		sleep 1
	done

	if ! (echo "$query" | grep -w "Driver restart and PCI reset" | grep -qw "\-Supported"); then
		log "INFO: NIC Firmware reset is not supported. Host power cycle is required"
		ilog "$query"
		return
	fi

	log "INFO: Running NIC Firmware reset"
	# Wait for these messages to be pulled by the rshim service
	# as mlxfwreset will restart the DPU
	sleep 3

	msg=$(mlxfwreset -d $reset_dev -y -l 3 --sync 1 r 2>&1)
	if [ $? -ne 0 ]; then
		log "INFO: NIC Firmware reset failed. System level reset is required"
		log "INFO: $msg"
	else
		log "INFO: NIC Firmware reset done"
		if [ "$(running_nic_fw)" == "${PROVIDED_NIC_FW_VERSION}" ]; then
			log "INFO: NIC Firmware reset passed. Running NIC FW: ${PROVIDED_NIC_FW_VERSION}"
		else
			log "INFO: NIC Firmware reset failed. Host power cycle is required"
		fi
	fi
}

update_nic_firmware()
{
	if [ $NIC_FW_UPDATE_DONE -eq 0 ]; then
		fw_update
		return $?
	fi
}

reset_nic_firmware()
{
	if [ "$NIC_FW_RESET" != "yes" ]; then
		if [ $NIC_FW_UPDATE_PASSED -eq 1 ]; then
			log "INFO: NIC firmware was updated to $(provided_nic_fw). NIC firmware reset is disabled (NIC_FW_RESET=no). Run mlxfwreset or power cycle the host to activate it"
		else
			log "INFO: Skip NIC Firmware reset"
		fi
		return
	fi

	if [ $NIC_FW_UPDATE_DONE -eq 1 ]; then
		if [ $NIC_FW_UPDATE_PASSED -eq 1 ]; then
			# Reset NIC FW
			fw_reset
		fi
	fi
}

configure_sfs()
{
	: > /etc/mellanox/mlnx-sf.conf

	# Get all PCI IDs for BlueField devices
	all_pciids=$(lspci -nD 2> /dev/null | grep 15b3:a2d[26cf] | awk '{print $1}')

	if [ -z "$all_pciids" ]; then
		return
	fi

	# Check if Socket Direct mode is active (PF_SD_GROUP=1 in mlxconfig)
	sd_mode=0
	local mftcfg=mstconfig
	if [ -x /usr/bin/mlxconfig ]; then
		mftcfg=mlxconfig
	fi
	for pciid in $all_pciids; do
		if ($mftcfg -d ${pciid} -e q PF_SD_GROUP 2>/dev/null | grep -o 'PF_SD_GROUP.*' | awk '{print $3}' | grep -q "^1$"); then
			sd_mode=1
			break
		fi
	done

	if [ $sd_mode -eq 1 ]; then
		# Socket Direct: create one SF per PCI domain on function 0.
		# Result: one SF on 0002:01:00.0 and one on 0006:01:00.0
		declare -A sd_domains
		for pciid in $all_pciids; do
			domain="${pciid%%:*}"
			sd_domains[$domain]=1
		done
		sorted_domains=($(echo "${!sd_domains[@]}" | tr ' ' '\n' | sort))
		for domain in "${sorted_domains[@]}"; do
			pciid="${domain}:01:00.0"
			# Verify this PCI ID actually exists
			if echo "$all_pciids" | grep -q "^${pciid}$"; then
				cat >> /etc/mellanox/mlnx-sf.conf << EOF
/sbin/mlnx-sf --action create --device $pciid --sfnum 0 --hwaddr $(uuidgen | sed -e 's/-//;s/^\(..\)\(..\)\(..\)\(..\)\(..\).*$/02:\1:\2:\3:\4:\5/')
EOF
			fi
		done
	else
		# Non-SD: one SF per PCI device (original behavior)
		for pciid in $all_pciids
		do
			cat >> /etc/mellanox/mlnx-sf.conf << EOF
/sbin/mlnx-sf --action create --device $pciid --sfnum 0 --hwaddr $(uuidgen | sed -e 's/-//;s/^\(..\)\(..\)\(..\)\(..\)\(..\).*$/02:\1:\2:\3:\4:\5/')
EOF
		done
	fi
}

configure_ovs()
{
	if (lspci -n -d 15b3: | grep -wq 'a2df'); then
		if [ -e /etc/mellanox/mlnx-ovs.conf ]; then
			ilog "Enable OVS DOCA on BlueField-4"
			sed -i -e "s/OVS_DOCA=.*/OVS_DOCA=yes/" /etc/mellanox/mlnx-ovs.conf
		else
			ilog "OVS configuration file is missing: /etc/mellanox/mlnx-ovs.conf"
		fi
	fi
}

update_uefi_boot_entries()
{
	ilog "Updating EFI boot entries:"
	efivars_mount=0
	if [ ! -d /sys/firmware/efi/efivars ]; then
		mount -t efivarfs none /sys/firmware/efi/efivars
		efivars_mount=1
	fi

	ilog "Remove old boot entries"
	ilog "$(bfbootmgr --cleanall 2>&1)"
	/bin/rm -f /sys/firmware/efi/efivars/Boot* > /dev/null 2>&1
	/bin/rm -f /sys/firmware/efi/efivars/dump-* > /dev/null 2>&1

	BFCFG=$(which bfcfg 2> /dev/null)
if [ -n "$BFCFG" ]; then
	# Create PXE boot entries
	if [ -e /etc/bf.cfg ]; then
		mv /etc/bf.cfg /etc/bf.cfg.orig
	fi

	cat > /etc/bf.cfg << EOF
BOOT0=DISK
BOOT1=NET-NIC_P0-IPV4
BOOT2=NET-NIC_P0-IPV6
BOOT3=NET-NIC_P1-IPV4
BOOT4=NET-NIC_P1-IPV6
BOOT5=NET-OOB-IPV4
BOOT6=NET-OOB-IPV6
BOOT7=NET-NIC_P0-IPV4-HTTP
BOOT8=NET-NIC_P1-IPV4-HTTP
BOOT9=NET-OOB-IPV4-HTTP
PXE_DHCP_CLASS_ID=$DHCP_CLASS_ID
EOF

	$BFCFG
	rc=$?
	if [ $rc -ne 0 ]; then
		if (grep -q "boot: failed to get MAC" /tmp/bfcfg.log > /dev/null 2>&1); then
			err_msg="Failed to add PXE boot entries"
		fi
	fi

	RC=$((RC+rc))
	cat >> $LOG << EOF

### Adding PXE boot entries: ###
$(cat /etc/bf.cfg)
### bfcfg LOG: ###
$(cat /tmp/bfcfg.log)
### bfcfg log End ###
EOF
	# Restore the original bf.cfg
	/bin/rm -f /etc/bf.cfg
	if [ -e /etc/bf.cfg.orig ]; then
		grep -v PXE_DHCP_CLASS_ID= /etc/bf.cfg.orig > /etc/bf.cfg
		chmod --reference=/etc/bf.cfg.orig /etc/bf.cfg
		/bin/rm -f /etc/bf.cfg.orig
	fi
fi

	if [[ -n "$BFCFG" && -e /etc/bf.cfg ]]; then
		$BFCFG
		rc=$?
		if [ $rc -ne 0 ]; then
			if (grep -q "boot: failed to get MAC" /tmp/bfcfg.log > /dev/null 2>&1); then
				err_msg="Failed to add PXE boot entries"
			fi
		fi

		RC=$((RC+rc))
		cat >> $LOG << EOF

### Applying original bf.cfg: ###
$(cat /etc/bf.cfg)
### bfcfg LOG: ###
$(cat /tmp/bfcfg.log)
### bfcfg log End ###
EOF
	fi

	if [ $efivars_mount -eq 1 ]; then
		umount /sys/firmware/efi/efivars
	fi
}

BMC_IP=${BMC_IP:-"192.168.240.1"}
BMC_PORT=${BMC_PORT:-"443"}
BMC_USER=${BMC_USER:-"root"}
DEFAULT_BMC_PASSWORD="0penBmc"
TMP_BMC_PASSWORD="Nvidia_12345!"
RESET_BMC_PASSWORD=0
BMC_PASSWORD=${BMC_PASSWORD:-""}
BMC_SSH_USER=${BMC_SSH_USER:-"$BMC_USER"}
BMC_SSH_PASSWORD=${BMC_SSH_PASSWORD:-"$BMC_PASSWORD"}
NEW_BMC_PASSWORD=${NEW_BMC_PASSWORD:-""}
UEFI_PASSWORD=${UEFI_PASSWORD:-""}
NEW_UEFI_PASSWORD=${NEW_UEFI_PASSWORD:-""}
OOB_IP=${OOB_IP:-"192.168.240.2"}
OOB_NETPREFIX=${OOB_NETPREFIX:-"29"}
BMC_IP_TIMEOUT=${BMC_IP_TIMEOUT:-60}
BMC_TASK_TIMEOUT=${BMC_TASK_TIMEOUT:-"1800"}
UPDATE_BMC_FW=${UPDATE_BMC_FW:-"yes"}
BMC_REBOOT=${BMC_REBOOT:-"no"}
CEC_REBOOT=${CEC_REBOOT:-"no"}
BMC_UPGRADE_RESET=${BMC_UPGRADE_RESET:-"no"}
FIELD_MODE_SET=0
UPDATE_CEC_FW=${UPDATE_CEC_FW:-"yes"}
BMC_INSTALLED_VERSION=""
BMC_MIN_MULTIPART_VERSION="24.04"
CEC_MIN_RESET_VERSION="00.02.0180.0000"
UPDATE_DPU_GOLDEN_IMAGE=${UPDATE_DPU_GOLDEN_IMAGE:-"yes"}
UPDATE_NIC_FW_GOLDEN_IMAGE=${UPDATE_NIC_FW_GOLDEN_IMAGE:-"yes"}
UPDATE_CERTIFICATES=${UPDATE_CERTIFICATES:-"yes"}
RESET_BMC_RSHIM_LOG=${RESET_BMC_RSHIM_LOG:-"yes"}
bmc_pref=""
if (lspci -n -d 15b3: | grep -wq 'a2dc'); then
	bmc_pref="bf3"
	cec_sfx="fwpkg"
	if [ -d /BF3BMC ]; then
		NIC_FW_GI_PATH=${NIC_FW_GI_PATH:-"/BF3BMC/golden_images/fw"}
		DPU_GI_PATH=${DPU_GI_PATH:-"/BF3BMC/golden_images/dpu"}
		BMC_PATH=${BMC_PATH:-"/BF3BMC/bmc"}
		CEC_PATH=${CEC_PATH:-"/BF3BMC/cec"}
	else
		NIC_FW_GI_PATH=${NIC_FW_GI_PATH:-"/lib/firmware/mellanox/bmc"}
		DPU_GI_PATH=${DPU_GI_PATH:-"/lib/firmware/mellanox/bmc"}
		BMC_PATH=${BMC_PATH:-"/lib/firmware/mellanox/bmc"}
		CEC_PATH=${CEC_PATH:-"/lib/firmware/mellanox/cec"}
	fi
elif (lspci -n -d 15b3: | grep -wq 'a2d6'); then
	bmc_pref="bf2"
	# BF2 does not support Golden Images
	UPDATE_DPU_GOLDEN_IMAGE="no"
	UPDATE_NIC_FW_GOLDEN_IMAGE="no"
	if [ -d /BF2BMC ]; then
		cec_sfx="bin"
		BMC_PATH=${BMC_PATH:-"/BF2BMC/bmc"}
		CEC_PATH=${CEC_PATH:-"/BF2BMC/cec"}
	else
		BMC_PATH=${BMC_PATH:-"/lib/firmware/mellanox/bmc"}
		CEC_PATH=${CEC_PATH:-"/lib/firmware/mellanox/cec"}
	fi
fi

FORCE_BMC_FW_INSTALL=${FORCE_BMC_FW_INSTALL:-"no"}
FORCE_CEC_INSTALL=${FORCE_CEC_INSTALL:-"no"}

export NIC_FW_GI_PATH
export DPU_GI_PATH
export BMC_PATH
export CEC_PATH

BMC_CREDENTIALS="'{\"username\":\"$BMC_USER\", \"password\":\"${BMC_PASSWORD}\"}'"
BMC_LINK_UP="no"
BMC_FIRMWARE_UPDATED="no"
export BMC_TOKEN=""
export task_id=""
export task_state=""
export task_status=""

SSH="ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
SCP="scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

reset_bmc_rshim_log()
{
	ilog "Resetting BMC Rshim log"
	is_bmc_rshim=$(sshpass -p $BMC_SSH_PASSWORD $SSH ${BMC_SSH_USER}@${BMC_IP} 'test -e /dev/rshim0/misc && echo "yes" || echo "no"')
	if [ "$is_bmc_rshim" == "no" ]; then
		ilog "BMC Rshim is not found"
		return
	fi
	ilog "$(sshpass -p $BMC_SSH_PASSWORD $SSH ${BMC_SSH_USER}@${BMC_IP} 'echo "CLEAR_ON_READ 1" > /dev/rshim0/misc')"
	log "Resetting BMC Rshim log"
	# Wait for the misc to flush
	sleep 10
	ilog "$(sshpass -p $BMC_SSH_PASSWORD $SSH ${BMC_SSH_USER}@${BMC_IP} 'cat /dev/rshim0/misc')"
	ilog "$(sshpass -p $BMC_SSH_PASSWORD $SSH ${BMC_SSH_USER}@${BMC_IP} 'echo "CLEAR_ON_READ 0" > /dev/rshim0/misc')"
	log "Rshim log cleared"
}

skip_bmc()
{
	log "WARN Skipping BMC components upgrade."
	RC=$((RC+1))
	UPDATE_BMC_FW="no"
	UPDATE_CEC_FW="no"
	UPDATE_DPU_GOLDEN_IMAGE="no"
	UPDATE_NIC_FW_GOLDEN_IMAGE="no"
}

wait_for_bmc_ip()
{
    SECONDS=0
    while ! (ping -c 3 $BMC_IP > /dev/null 2>&1)
    do
        sleep 10
        if [ $SECONDS -gt $BMC_IP_TIMEOUT ]; then
            if ! (ping -c 3 $BMC_IP > /dev/null 2>&1); then
                rlog "ERR Failed to access BMC"
                ilog "- ERROR: Failed to access $BMC_IP after $SECONDS sec."
                RC=$((RC+1))
                return 1
            fi
        fi
    done
    sleep 60
}

create_vlan()
{
	if is_cmx; then
		log "INFO: CMX has no DPU BMC. Skipping BMC operations"
		UPDATE_BMC_FW="no"
		UPDATE_CEC_FW="no"
		UPDATE_DPU_GOLDEN_IMAGE="no"
		UPDATE_NIC_FW_GOLDEN_IMAGE="no"
		return 1
	fi

	if [ "$BMC_LINK_UP" == "yes" ]; then
		return 0
	fi

	if [ "$(get_field_mode)" == "01" ]; then
		set_field_mode '00'
		FIELD_MODE_SET=1
		bmc_reboot_from_dpu
	fi

	ilog "Creating VLAN 4040"
	if [ ! -d "/sys/bus/platform/drivers/mlxbf_gige" ]; then
		ilog "- ERROR: mlxbf_gige driver is not loaded"
		RC=$((RC+1))
		return 1
	fi
	OOB_IF=$(ls -1 "/sys/bus/platform/drivers/mlxbf_gige/MLNXBF17:00/net")
	ilog "Configuring VLAN id 4040 on ${OOB_IF}. This operation may take up to $BMC_IP_TIMEOUT seconds"
	SECONDS=0
	while ! (ping -c 3 $BMC_IP > /dev/null 2>&1); do
		if [ $SECONDS -gt $BMC_IP_TIMEOUT ]; then
			rlog "ERR Failed to create VLAN."
			ilog "- ERROR: Failed to create VLAN interface after $SECONDS sec. All the BMC related operations will be skipped."
			skip_bmc
			return 1
		fi
		ilog "Bringing up ${OOB_IF} interface..."
		ilog "$(ip link set dev ${OOB_IF} up 2>&1)"
		while [ "$(cat /sys/class/net/${OOB_IF}/operstate 2> /dev/null)" != "up" ]; do
			ilog "${OOB_IF} status is $(cat /sys/class/net/${OOB_IF}/operstate 2>&1) after $SECONDS sec."
			if [ $SECONDS -gt $BMC_IP_TIMEOUT ]; then
				rlog "ERR Failed to bring UP ${OOB_IF}."
				ilog "- ERROR: Failed to bring UP ${OOB_IF} interface after $SECONDS sec. All the BMC related operations will be skipped."
				skip_bmc
				return 1
			fi
			sleep 1
		done
		ilog "${OOB_IF} interface is UP."
		ilog "$(ip link show ${OOB_IF} 2>&1)"
		if [ ! -d /sys/class/net/vlan4040 ]; then
			ilog "Bringing up VLAN4040 interface..."
			ilog "$(ip link add link ${OOB_IF} name vlan4040 type vlan id 4040 2>&1)"
			ilog "$(ip link set dev vlan4040 up 2>&1)"
		fi
		while [ "$(cat /sys/class/net/vlan4040/operstate 2> /dev/null)" != "up" ]; do
			ilog "VLAN4040 status is $(cat /sys/class/net/vlan4040/operstate 2>&1) after $SECONDS sec."
			if [ $SECONDS -gt $BMC_IP_TIMEOUT ]; then
				rlog "ERR Failed to bring UP vlan4040"
				ilog "- ERROR: Failed to bring UP vlan4040 interface after $SECONDS sec. All the BMC related operations will be skipped."
				skip_bmc
				return 1
			fi
			sleep 1
		done
		ilog "VLAN4040 interface is UP."
		ilog "Running: dhclient -e METRIC=1025 -e IF_METRIC=1025 vlan4040"
		output=$(dhclient -e METRIC=1025 -e IF_METRIC=1025 vlan4040 2>&1)
		rc=$?
		ilog "$output"
		sleep 5
		ilog "$(ip addr show vlan4040 2>&1)"
		if (ping -c 3 $BMC_IP > /dev/null 2>&1); then
			break
		fi
		if [ $rc -ne 0 ]; then
			ilog "dhclient failed"
			ilog "Configuring static IP: ${OOB_IP}/${OOB_NETPREFIX} for vlan4040"
			ip addr add ${OOB_IP}/${OOB_NETPREFIX} brd + dev vlan4040
			ilog "$(ip addr show vlan4040 2>&1)"
		fi
	done
	BMC_LINK_UP="yes"
	return 0
}

prepare_sshpass_environment()
{
        if [ ! -f /dev/pts/ptmx ]; then
                echo "none  /dev/pts  devpts  defaults 0 0" >> /etc/fstab
                mount /dev/pts
        fi
        if [ ! -f /etc/passwd ]; then
                echo "root:x:0:0:root:/root:/bin/bash" >> /etc/passwd
        fi
}

get_field_mode()
{
    mode=$(ipmitool raw 0x32 0x68 2> /dev/null | tr -d ' ')
    echo "$mode"
}

set_field_mode()
{
    hvalue=$1

    ilog "Setting Field Mode to $hvalue"
    ilog "$(ipmitool raw 0x32 0x67 ${hvalue} 2>&1)"
}

get_bmc_token()
{
	cmd=$(echo curl -sSk -H \"Content-Type: application/json\" -X POST https://${BMC_IP}/login -d $BMC_CREDENTIALS)
	BMC_TOKEN=$(eval $cmd | jq -r ' .token')
	if [[ -z "$BMC_TOKEN" || "$BMC_TOKEN" == "null" ]]; then
		rlog "ERR Failed to get BMC token. Check BMC user/password"
		ilog "- ERROR: Failed to get BMC token using command: $cmd. Check BMC user/password."
		RC=$((RC+1))
		return 1
	fi
	return 0
}

change_uefi_password()
{
	UEFI_CREDENTIALS="'{\"Attributes\":{\"CurrentUefiPassword\":\"$UEFI_PASSWORD\",\"UefiPassword\":\"${NEW_UEFI_PASSWORD}\"}}'"
	cmd=$(echo curl -sSk -u $BMC_USER:"$BMC_PASSWORD" -H \"Content-Type: application/json\" -X PATCH https://${BMC_IP}/redfish/v1/Systems/Bluefield/Bios/Settings -d $UEFI_CREDENTIALS)
	ilog "Command: $cmd"
	output=$(eval $cmd)
	status=$(echo $output | jq '."@Message.ExtendedInfo"[0].Message')
	if [ "$status" != "\"The request completed successfully."\" ]; then
		rlog "ERR Failed to change UEFI password."
		ilog "Failed to change UEFI password. Output: $output"
		return 1
	fi

	ilog "UEFI password is set for the update. The new password will be activated on the second DPU reboot."

	return 0
}

change_bmc_password()
{
	current_password="$1"
	new_password="$2"

	NEW_BMC_CREDENTIALS="'{\"Password\":\"${new_password}\"}'"
	cmd=$(echo curl -sSk -u $BMC_USER:$current_password  -H \"Content-Type: application/json\" -X PATCH https://${BMC_IP}/redfish/v1/AccountService/Accounts/$BMC_USER -d $NEW_BMC_CREDENTIALS)
	output=$(eval $cmd)
	status=$(echo $output | jq '."@Message.ExtendedInfo"[0].Message')
	if [ "$status" != "\"The request completed successfully."\" ]; then
		rlog "ERR Failed to change BMC $BMC_USER password."
		ilog "Failed to change the password. Output: $output"
		return 1
	fi

	ilog "BMC password updated successfully."

	return 0
}

get_bmc_public_key()
{
		get_bmc_token
        SSH_PUBLIC_KEY=$(ssh-keyscan -t ed25519 ${OOB_IP} 2>&1 | tail -1 | cut -d ' ' -f 2-)

        pk_cmd=$(echo curl -sSk -H \"X-Auth-Token: $BMC_TOKEN\" -H \"Content-Type: application/json\" -X POST -d \'{\"RemoteServerIP\":\"${BMC_IP}\", \"RemoteServerKeyString\":\"$SSH_PUBLIC_KEY\"}\' https://$BMC_IP/redfish/v1/UpdateService/Actions/Oem/NvidiaUpdateService.PublicKeyExchange)
        bmc_pk=$(eval $pk_cmd | jq -r ' .Resolution')
		if [ "$bmc_pk" != "null" ]; then
			echo "$bmc_pk" >> /root/.ssh/authorized_keys
		fi
}

bmc_get_task_id()
{
	get_bmc_token
	task_id=$(curl -sSk -H "X-Auth-Token: $BMC_TOKEN" -X GET https://${BMC_IP}/redfish/v1/TaskService/Tasks | jq -r ' .Members' | grep odata.id | tail -1 | awk '{print $NF}' | tr -d '"')
	ilog "Task id: $task_id"
}

wait_bmc_task_complete()
{
	copy_status=$(curl -sSk -u $BMC_USER:$BMC_PASSWORD -X GET https://${BMC_IP}/redfish/v1/Chassis/Bluefield_ERoT | jq -r ' .Oem.Nvidia.BackgroundCopyStatus')
	if [ "X$copy_status" != "Xnull" ]; then
		if [ "$copy_status" != "Completed" ]; then
			ilog "BMC background copy is: $copy_status"
		fi

		SECONDS=0
		while [ "$copy_status" != "Completed" ]
		do
			if [ $SECONDS -gt $BMC_TASK_TIMEOUT ]; then
				ilog "- ERROR: BMC copy task timeout"
				RC=$((RC+1))
				break
			fi
			sleep 10
			copy_status=$(curl -sSk -u $BMC_USER:$BMC_PASSWORD -X GET https://${BMC_IP}/redfish/v1/Chassis/Bluefield_ERoT | jq -r ' .Oem.Nvidia.BackgroundCopyStatus')
		done
	fi

	bmc_get_task_id
	if [ -z "${task_id}" ]; then
		ilog "No active BMC task"
		return
	fi
	output=$(mktemp)
	#Check upgrade progress (%).
	get_bmc_token
	curl -sSk -H "X-Auth-Token: $BMC_TOKEN" https://${BMC_IP}${task_id} > $output
	percent_done=$(cat $output | jq -r ' .PercentComplete')
	SECONDS=0
	while [ "$percent_done" != "100" ]; do
		if [ "$percent_done" == "null" ]; then
			ilog "- ERROR: There is no task with task id: $task_id"
			RC=$((RC+1))
			break
		fi
		if [ $SECONDS -gt $BMC_TASK_TIMEOUT ]; then
			ilog "- ERROR: BMC task $task_id timeout"
			RC=$((RC+1))
			break
		fi
		get_bmc_token
		curl -sSk -H "X-Auth-Token: $BMC_TOKEN" https://${BMC_IP}${task_id} > $output
		percent_done=$(cat $output | jq -r ' .PercentComplete')
		task_state=$(cat $output | jq -r ' .TaskState')
		if [ "$task_state" == "Exception" ]; then
			ilog "- ERROR: BMC task $task_id exception"
			RC=$((RC+1))
			break
		fi
		sleep 10
	done
	task_state=$(jq '.TaskState' $output | tr -d '"')
	task_status=$(jq '.TaskStatus' $output | tr -d '"')

	if [ "$task_state$task_status" != "CompletedOK" ]; then
		echo "BMC task failed:"  >> $LOG
		cat $output >> $LOG
		RC=$((RC+1))
	fi
	/bin/rm -f $output
}

update_bmc_fw()
{
	rc=0
	wait_bmc_task_complete
	log "Updating BMC firmware"
	image=$(/bin/ls -1 {/mnt,/}${BMC_PATH}/${bmc_pref}*bmc*{fwpkg,tar} 2> /dev/null | grep -v preboot | tail -1)
	if [ -z "$image" ]; then
		ilog "- ERROR: Cannot find BMC firmware image"
		RC=$((RC+1))
		return 1
	fi
	ilog "Found BMC firmware image: $image"

	BMC_IMAGE_VERSION=$(cat {/mnt,/}${BMC_PATH}/${bmc_pref}-bmc-fw.version 2> /dev/null | head -1)
	if [ -z "$BMC_IMAGE_VERSION" ]; then
		if [[ "$image" =~ tar ]]; then
			# BlueField-2
			BMC_IMAGE_VERSION="$(strings -a -t d $image | grep -m 1 ExtendedVersion | cut -d '-' -f 2,3)"
		else
			BMC_IMAGE_VERSION="$(strings -a -t d $image | grep -m 1 BF- | grep -oE '[0-9]+\.[0-9]+-[0-9]+')"
		fi
	fi
	if [ -z "$BMC_IMAGE_VERSION" ]; then
		ilog "- ERROR: Cannot detect included BMC firmware version"
		RC=$((RC+1))
		return 1
	fi
	ilog "Provided BMC firmware version: $BMC_IMAGE_VERSION"

	get_bmc_token

	BMC_FIRMWARE_URL=$(curl -sSk -H "X-Auth-Token: $BMC_TOKEN" -X GET https://${BMC_IP}/redfish/v1/UpdateService/FirmwareInventory | grep BMC_Firmware | awk '{print $NF}' | tr -d \")
	ilog "- INFO: BMC_FIRMWARE_URL: $BMC_FIRMWARE_URL"
	BMC_INSTALLED_VERSION="$(curl -sSk -H "X-Auth-Token: $BMC_TOKEN" -X GET https://${BMC_IP}${BMC_FIRMWARE_URL} | jq -r ' .Version' | grep -o "\([0-9]\+\).\([0-9]\+\)-\([0-9]\+\)")"
	if [ -z "$BMC_INSTALLED_VERSION" ]; then
		ilog "- ERROR: Cannot detect running BMC firmware version"
		RC=$((RC+1))
		return 1
	fi
	ilog "Running BMC firmware version: $BMC_INSTALLED_VERSION"

	if [ "${BMC_IMAGE_VERSION}" == "${BMC_INSTALLED_VERSION}" ]; then
		if [ "X${FORCE_BMC_FW_INSTALL}" == "Xyes" ]; then
			ilog "Installed BMC version is the same as provided. FORCE_BMC_FW_INSTALL is set."
		else
			ilog "Installed BMC version is the same as provided. Skipping BMC firmware update."
			return 0
		fi
	fi

	ilog "Proceeding with the BMC firmware update."

	if [[ $(echo -e "${BMC_MIN_MULTIPART_VERSION}\n${BMC_INSTALLED_VERSION}" | sort -V | head -n1) == "${BMC_MIN_MULTIPART_VERSION}" ]]; then
		ilog "curl -sSk -u <BMC_USER:BMC_PASSWORD> https://${BMC_IP}/redfish/v1/UpdateService/update-multipart -F 'UpdateParameters={\"ForceUpdate\":true};type=application/octet-stream' -F UpdateFile=@${image}"
		output=$(curl -sSk -u $BMC_USER:$BMC_PASSWORD https://${BMC_IP}/redfish/v1/UpdateService/update-multipart -F 'UpdateParameters={"ForceUpdate":true};type=application/octet-stream' -F UpdateFile=@${image} 2>&1)
	else
		ilog "curl -sSk -u <BMC_USER:BMC_PASSWORD> -H "Content-Type: application/octet-stream" -X POST -T ${image} https://${BMC_IP}/redfish/v1/UpdateService"
		output=$(curl -sSk -u $BMC_USER:$BMC_PASSWORD -H "Content-Type: application/octet-stream" -X POST -T ${image} https://${BMC_IP}/redfish/v1/UpdateService 2>&1)
	fi
	ilog "BMC Firmware update: $output"

	BMC_FIRMWARE_UPDATED="yes"

	wait_bmc_task_complete
	post_bmc_install_message="INFO: BMC firmware was updated to: ${BMC_IMAGE_VERSION}"
	if [ "$BMC_REBOOT" != "yes" ]; then
		post_bmc_install_message="${post_bmc_install_message}. BMC restart is required"
	fi
	log "${post_bmc_install_message}"
	if [ "$BMC_UPGRADE_RESET" == "yes" ]; then
		BMC_UPGRADE_RESET=1 bfcfg -f /dev/null
	fi

	return $rc
}

update_cec_fw()
{
	rc=0
	wait_bmc_task_complete
	log "Updating CEC firmware"
	image=$(/bin/ls -1 {/mnt,/}${CEC_PATH}/${bmc_pref}*cec*${cec_sfx} 2> /dev/null | tail -1)

	if [ -z "$image" ]; then
		ilog "- ERROR: Cannot find CEC firmware image"
		RC=$((RC+1))
		return
	fi
	ilog "Found CEC firmware image: $image"

	CEC_IMAGE_VERSION=$(cat {/mnt,/}${CEC_PATH}/${bmc_pref}-cec-fw.version 2> /dev/null | head -1)
	if [ -z "$CEC_IMAGE_VERSION" ]; then
		CEC_IMAGE_VERSION="$(strings -a -t d $image | grep -m 1 cec | cut -d '-' -f 2- | sed -e 's/ //g;s/.n02//')"
	fi
	if [ -z "$CEC_IMAGE_VERSION" ]; then
		# BlueField-2 CEC version format
		CEC_IMAGE_VERSION_HEXA="$(echo $image | grep -o '\-\(.*\)_' | grep -o '\([0-9a-fA-F]\+\).\([0-9a-fA-F]\+\)')"
		CEC_IMAGE_VERSION=$(printf "%d" 0x${CEC_IMAGE_VERSION_HEXA%*.*}).$(printf "%d" 0x${CEC_IMAGE_VERSION_HEXA##*.})
	fi
	if [ -z "$CEC_IMAGE_VERSION" ]; then
		ilog "- ERROR: Cannot detect included CEC firmware version"
		RC=$((RC+1))
		return 1
	fi
	ilog "Provided CEC firmware version: $CEC_IMAGE_VERSION"

	get_bmc_token

	CEC_INSTALLED_VERSION="$(curl -sSk -H "X-Auth-Token: $BMC_TOKEN" -X GET https://${BMC_IP}/redfish/v1/UpdateService/FirmwareInventory/Bluefield_FW_ERoT | jq -r ' .Version' | sed -e "s/[_|-]/./g;s/.n02//")"
	if [ -z "$CEC_INSTALLED_VERSION" ]; then
		ilog "- ERROR: Cannot detect running CEC firmware version"
		RC=$((RC+1))
		return 1
	fi
	ilog "Running CEC firmware version: $CEC_INSTALLED_VERSION"

	if [ "${CEC_IMAGE_VERSION}" == "${CEC_INSTALLED_VERSION}" ]; then
		if [ "X${FORCE_CEC_INSTALL}" == "Xyes" ]; then
			ilog "Installed CEC version is the same as provided. FORCE_CEC_INSTALL is set."
		else
			ilog "Installed CEC version is the same as provided. Skipping CEC firmware update."
			return 0
		fi
	fi

	ilog "Proceeding with the CEC firmware update..."

	if [ -z "$BMC_FIRMWARE_URL" ]; then
		BMC_FIRMWARE_URL=$(curl -sSk -H "X-Auth-Token: $BMC_TOKEN" -X GET https://${BMC_IP}/redfish/v1/UpdateService/FirmwareInventory | grep BMC_Firmware | awk '{print $NF}' | tr -d \")
		ilog "- INFO: BMC_FIRMWARE_URL: $BMC_FIRMWARE_URL"
	fi

	if [ -z "$BMC_INSTALLED_VERSION" ]; then
		BMC_INSTALLED_VERSION="$(curl -sSk -H "X-Auth-Token: $BMC_TOKEN" -X GET https://${BMC_IP}${BMC_FIRMWARE_URL} | jq -r ' .Version' | grep -o "\([0-9]\+\).\([0-9]\+\)-\([0-9]\+\)")"
		if [ -z "$BMC_INSTALLED_VERSION" ]; then
			ilog "- ERROR: Cannot detect running BMC firmware version"
			RC=$((RC+1))
			return 1
		fi
	fi

	if [[ $(echo -e "${BMC_MIN_MULTIPART_VERSION}\n${BMC_INSTALLED_VERSION}" | sort -V | head -n1) == "${BMC_MIN_MULTIPART_VERSION}" ]]; then
		ilog "curl -sSk -u <BMC_USER:BMC_PASSWORD> https://${BMC_IP}/redfish/v1/UpdateService/update-multipart -F 'UpdateParameters={\"ForceUpdate\":true};type=application/octet-stream' -F UpdateFile=@${image}"
		output=$(curl -sSk -u $BMC_USER:$BMC_PASSWORD https://${BMC_IP}/redfish/v1/UpdateService/update-multipart -F 'UpdateParameters={"ForceUpdate":true};type=application/octet-stream' -F UpdateFile=@${image} 2>&1)
	else
		ilog "curl -sSk -u <BMC_USER:BMC_PASSWORD> -H "Content-Type: application/octet-stream" -X POST -T ${image} https://${BMC_IP}/redfish/v1/UpdateService"
		output=$(curl -sSk -u $BMC_USER:$BMC_PASSWORD -H "Content-Type: application/octet-stream" -X POST -T ${image} https://${BMC_IP}/redfish/v1/UpdateService 2>&1)
	fi
	ilog "CEC Firmware update: $output"

	wait_bmc_task_complete
	if [ "$CEC_REBOOT" == "yes" ]; then
		if [[ $(echo -e "${CEC_MIN_RESET_VERSION}\n${CEC_INSTALLED_VERSION}" | sort -V | head -n1) == "${CEC_MIN_RESET_VERSION}" ]]; then
			log "Rebooting CEC..."
			output=$(curl -sSk -u $BMC_USER:"$BMC_PASSWORD" -H "Content-Type: application/json" -X POST -d '{"ResetType": "GracefulRestart"}' https://${BMC_IP}/redfish/v1/Chassis/Bluefield_ERoT/Actions/Chassis.Reset)
			status=$(echo $output | jq '."@Message.ExtendedInfo"[0].Message')
			if [ "$status" == "\"The request completed successfully."\" ]; then
				log "INFO: CEC firmware was updated to ${CEC_IMAGE_VERSION}."
			else
				rc=1
				rlog "ERR Failed to reset CEC"
				ilog "Failed to reset CEC. Output: $output"
				log "INFO: CEC firmware was updated to ${CEC_IMAGE_VERSION}. Host power cycle is required"
			fi
		else
			log "INFO: CEC firmware was updated to ${CEC_IMAGE_VERSION}. Host power cycle is required"
		fi
	fi

	if [ "$BMC_UPGRADE_RESET" == "yes" ]; then
		BMC_UPGRADE_RESET=1 bfcfg -f /dev/null
	fi

	return $rc
}

bmc_reboot()
{
	log "Rebooting BMC..."
	get_bmc_token
	curl -sSk -H "X-Auth-Token: $BMC_TOKEN" -H "Content-Type: application/json" -X POST https://${BMC_IP}/redfish/v1/Managers/Bluefield_BMC/Actions/Manager.Reset -d '{"ResetType":"GracefulRestart"}'
	sleep 10
	wait_for_bmc_ip
}

bmc_reboot_from_dpu()
{
	ipmitool mc reset cold
	sleep 10
}

update_dpu_golden_image()
{
	rc=0
	log "Updating DPU Golden Image"
	image=$(/bin/ls -1 {/mnt,/}${DPU_GI_PATH}/${bmc_pref}*preboot-install.bfb 2> /dev/null | tail -1)

	if [ -z "$image" ]; then
		ilog "DPU golden image was not found"
		RC=$((RC+rc))
		return
	fi

	prepare_sshpass_environment

	ilog "Found DPU Golden Image: $image"
	DPU_GI_IMAGE_VERSION="$(sha256sum $image | awk '{print $1}')"
	ilog "Provided DPU Golden Image version: $DPU_GI_IMAGE_VERSION"

	DPU_GI_INSTALLED_VERSION="$(sshpass -p $BMC_SSH_PASSWORD $SSH ${BMC_SSH_USER}@${BMC_IP} dpu_golden_image golden_image_arm -V 2> /dev/null)"
	ilog "Installed DPU Golden Image version: $DPU_GI_INSTALLED_VERSION"

	wait_bmc_task_complete

	if [ "$DPU_GI_IMAGE_VERSION" == "$DPU_GI_INSTALLED_VERSION" ]; then
		ilog "Installed DPU Golden Image version is the same as provided. Skipping DPU Golden Image update."
	else
		sshpass -p $BMC_SSH_PASSWORD $SSH ${BMC_SSH_USER}@${BMC_IP} mkdir -p ${BMC_TMP_DIR}/golden-image-arm
		ilog "Copying $image to ${BMC_SSH_USER}@${BMC_IP}:${BMC_TMP_DIR}/golden-image-arm"
		sshpass -p $BMC_SSH_PASSWORD $SCP $image ${BMC_SSH_USER}@${BMC_IP}:${BMC_TMP_DIR}/golden-image-arm
		ilog "Installing DPU Golden Image on the BMC by: dpu_golden_image golden_image_arm -w ${BMC_TMP_DIR}/golden-image-arm/$(basename $image)"
		output=$(sshpass -p $BMC_SSH_PASSWORD $SSH ${BMC_SSH_USER}@${BMC_IP} dpu_golden_image golden_image_arm -w ${BMC_TMP_DIR}/golden-image-arm/$(basename $image) 2>&1)
		if [ $? -eq 0 ]; then
			log "DPU Golden Image installed successfully"
		else
			log "DPU Golden Image installed failed"
			rc=1
		fi
		ilog "$output"
	fi
}

update_nic_firmware_golden_image()
{
	rc=0
	log "Updating NIC firmware Golden Image"
	image=$(/bin/ls -1 {/mnt,/}${NIC_FW_GI_PATH}/*${dpu_part_number}* 2> /dev/null | tail -1)

	if [ -z "$image" ]; then
		ilog "NIC firmware Golden Image for $dpu_part_number was not found"
		RC=$((RC+rc))
		return
	fi

	prepare_sshpass_environment

	ilog "Found NIC firmware Golden Image: $image"
	NIC_GI_IMAGE_VERSION="$(sha256sum $image | awk '{print $1}')"
	ilog "Provided NIC firmware Golden Image version: $NIC_GI_IMAGE_VERSION"

	NIC_GI_INSTALLED_VERSION="$(sshpass -p $BMC_SSH_PASSWORD $SSH ${BMC_SSH_USER}@${BMC_IP} dpu_golden_image golden_image_nic -V 2> /dev/null)"
	ilog "Installed NIC firmware Golden Image version: $NIC_GI_INSTALLED_VERSION"

	if [ "$NIC_GI_IMAGE_VERSION" == "$NIC_GI_INSTALLED_VERSION" ]; then
		ilog "Installed NIC firmware Golden Image version is the same as provided. Skipping NIC firmware Golden Image update."
		return 0
	fi

	wait_bmc_task_complete

	sshpass -p $BMC_SSH_PASSWORD $SSH ${BMC_SSH_USER}@${BMC_IP} mkdir -p ${BMC_TMP_DIR}/golden-image-nic
	sshpass -p $BMC_SSH_PASSWORD $SCP $image ${BMC_SSH_USER}@${BMC_IP}:${BMC_TMP_DIR}/golden-image-nic
	output=$(sshpass -p $BMC_SSH_PASSWORD $SSH ${BMC_SSH_USER}@${BMC_IP} dpu_golden_image golden_image_nic -w ${BMC_TMP_DIR}/golden-image-nic/$(basename $image) 2>&1)
	if [ $? -eq 0 ]; then
		log "NIC firmware Golden Image installed successfully"
	else
		log "NIC firmware Golden Image installed failed"
		rc=1
	fi
	ilog "$output"
	return $rc
}

update_certificates()
{
	rc=0
	log "Updating certificates"

	wait_bmc_task_complete

	# Get the number of existing certificates
	num_certs=$(curl -sSk -u $BMC_USER:$BMC_PASSWORD -X GET https://${BMC_IP}/redfish/v1/Systems/Bluefield/Oem/Nvidia/SystemConfigProfile/Truststore/NvidiaCertificates | jq '."Members@odata.count"')
	ilog "Number of existing certificates: $num_certs"
	if [ $num_certs -gt 0 ]; then
		ilog "Checking if certificates are already uploaded"
		uploaded_pem_certs=0
		cert_ids=$(curl -sSk -u $BMC_USER:$BMC_PASSWORD -X GET https://${BMC_IP}/redfish/v1/Systems/Bluefield/Oem/Nvidia/SystemConfigProfile/Truststore/NvidiaCertificates | jq '."Members"[] | ."@odata.id"' | tr -d '"')
		for cert_id in $cert_ids; do
			curl -sSk -u $BMC_USER:$BMC_PASSWORD -X GET https://${BMC_IP}${cert_id} | jq '."CertificateType"' | grep -q '"PEM"'
			if [ $? -eq 0 ]; then
				uploaded_pem_certs=$((uploaded_pem_certs+1))
			fi
		done
		if [ $uploaded_pem_certs -gt 0 ]; then
			ilog "Found $uploaded_pem_certs PEM certificates already uploaded"
			return $rc
		fi
	fi

	# Create JSON file with certificates
	cat << EOF > ${CA_CHAIN_JSON}
	{
		"CertificateType": "PEM",
		"CertificateString": "$(cat ${L2_CERT} ${L1_CERT} | sed ':a;N;$!ba;s/\n/\\n/g')"
	}
EOF

	# Upload certificates to BMC
	ilog "curl -sSk -u <BMC_USER:BMC_PASSWORD> -X POST https://${BMC_IP}/redfish/v1/Systems/Bluefield/Oem/Nvidia/SystemConfigProfile/Truststore/NvidiaCertificates -d @${CA_CHAIN_JSON}"
	output=$(curl -sSk -u $BMC_USER:$BMC_PASSWORD -X POST https://${BMC_IP}/redfish/v1/Systems/Bluefield/Oem/Nvidia/SystemConfigProfile/Truststore/NvidiaCertificates -d @${CA_CHAIN_JSON} 2>&1)
	status=$(echo $output | jq '."Issuer"."Organization"')
	if [ "$status" == "\"NVIDIA"\" ]; then
		log "INFO: Certificates uploaded successfully"
	else
		rc=1
		rlog "ERR Failed to upload certificates"
		ilog "Failed to upload certificates. Output: $output"
	fi

	return $rc
}

bmc_components_update()
{
	if function_exists pre_bmc_components_update; then
		log "INFO: Running pre_bmc_components_update from bf.cfg"
		pre_bmc_components_update
	fi

	if [[ ! -z "$UEFI_PASSWORD" && ! -z "$NEW_UEFI_PASSWORD" ]]; then
		if [[ -z "$BMC_USER" || -z "$BMC_PASSWORD" ]]; then
			ilog "BMC_USER and/or BMC_PASSWORD are not defined. Skipping UEFI password change."
		else
			create_vlan || return
			change_uefi_password
		fi
	fi

	if [[ "$UPDATE_BMC_FW" == "yes" || "$UPDATE_CEC_FW" == "yes" || "$UPDATE_DPU_GOLDEN_IMAGE" == "yes" || "$UPDATE_NIC_FW_GOLDEN_IMAGE" == "yes" || ! -z "$NEW_BMC_PASSWORD" ]]; then
		if [[ -z "$BMC_USER" || -z "$BMC_PASSWORD" ]]; then
			ilog "BMC_USER and/or BMC_PASSWORD are not defined. Skipping BMC components upgrade."
			skip_bmc
			return
		else
			ilog "INFO: Running BMC components update flow"
			create_vlan || return
			# get_bmc_public_key
			if [ "$BMC_LINK_UP" == "yes" ]; then
				if [ ! -z "$NEW_BMC_PASSWORD" ]; then
					if change_bmc_password "$BMC_PASSWORD" "$NEW_BMC_PASSWORD"; then
						if [ "$BMC_PASSWORD" == "$BMC_SSH_PASSWORD" ]; then
							BMC_SSH_PASSWORD="$NEW_BMC_PASSWORD"
						fi
						BMC_PASSWORD="$NEW_BMC_PASSWORD"
					else
						skip_bmc
						return
					fi
				elif [ "$BMC_PASSWORD" == "$DEFAULT_BMC_PASSWORD" ]; then
					ilog "BMC password has the default value. Changing to the temporary password."
					if change_bmc_password "$BMC_PASSWORD" "$TMP_BMC_PASSWORD"; then
						BMC_PASSWORD="$TMP_BMC_PASSWORD"
						BMC_SSH_PASSWORD="$TMP_BMC_PASSWORD"
					else
						skip_bmc
						return
					fi
					RESET_BMC_PASSWORD=1
				fi
				BMC_CREDENTIALS="'{\"username\":\"$BMC_USER\", \"password\":\"${BMC_PASSWORD}\"}'"
			else
				skip_bmc
				return
			fi
		fi

		if ! get_bmc_token; then
			skip_bmc
			return
		fi

	else
		return
	fi

	if [ "$RESET_BMC_RSHIM_LOG" == "yes" ]; then
		reset_bmc_rshim_log
	fi

	if function_exists bmc_custom_action1; then
		log "INFO: Running bmc_custom_action1 from bf.cfg"
		bmc_custom_action1
	fi

	if [[ "$UPDATE_BMC_FW" == "yes" && "$BMC_LINK_UP" == "yes" ]]; then
		update_bmc_fw
	fi

	if function_exists bmc_custom_action2; then
		log "INFO: Running bmc_custom_action2 from bf.cfg"
		bmc_custom_action2
	fi

	if [[ "$UPDATE_CEC_FW" == "yes" && "$BMC_LINK_UP" == "yes" ]]; then
		update_cec_fw
	fi

	if function_exists bmc_custom_action3; then
		log "INFO: Running bmc_custom_action3 from bf.cfg"
		bmc_custom_action3
	fi

	if [[ "$UPDATE_BMC_FW" == "yes" && "$BMC_LINK_UP" == "yes" && "$BMC_REBOOT" == "yes" && "$BMC_FIRMWARE_UPDATED" == "yes" ]]; then
		bmc_reboot
	fi

	if function_exists bmc_custom_action4; then
		log "INFO: Running bmc_custom_action4 from bf.cfg"
		bmc_custom_action4
	fi

	if [[ "$UPDATE_DPU_GOLDEN_IMAGE" == "yes" && "$BMC_LINK_UP" == "yes" ]]; then
		update_dpu_golden_image
	fi

	if function_exists bmc_post_dpu_gi; then
		log "INFO: Running bmc_post_dpu_gi from bf.cfg"
		bmc_post_dpu_gi
	fi

	if [[ "$UPDATE_NIC_FW_GOLDEN_IMAGE" == "yes" && "$BMC_LINK_UP" == "yes" ]]; then
		if [ -z "${dpu_part_number}" ]; then
			log "Cannot identify DPU Part Number. Skipping NIC firmware Golden Image update."
		else
			update_nic_firmware_golden_image
		fi
	fi

	if function_exists bmc_post_nic_fw_gi; then
		log "INFO: Running bmc_post_nic_fw_gi from bf.cfg"
		bmc_post_nic_fw_gi
	fi

	if function_exists bmc_pre_certificates; then
		log "INFO: Running bmc_pre_certificates from bf.cfg"
		bmc_pre_certificates
	fi

	if [ "$UPDATE_CERTIFICATES" == "yes"  ]; then
		update_certificates
	fi

	if function_exists bmc_post_certificates; then
		log "INFO: Running bmc_post_certificates from bf.cfg"
		bmc_post_certificates
	fi

	if [[ "X${BMC_REBOOT}" == "Xyes" && "X${BMC_REBOOT_CONFIG}" == "Xyes" && "${BMC_CONFIG_UPDATED}" == "yes" ]]; then
		bmc_reboot
	fi

	if [ $RESET_BMC_PASSWORD -eq 1 ]; then
		ilog "Reset BMC configuration to default"
		output=$(curl -sSk -u $BMC_USER:"$BMC_PASSWORD" -H "Content-Type: application/json" -X POST https://${BMC_IP}/redfish/v1/Managers/Bluefield_BMC/Actions/Manager.ResetToDefaults -d '{"ResetToDefaultsType": "ResetAll"}')
		status=$(echo $output | jq '."@Message.ExtendedInfo"[0].Message')
		if [ "$status" != "\"The request completed successfully."\" ]; then
			rlog "ERR Failed to reset BMC $BMC_USER password."
			ilog "Failed to reset BMC $BMC_USER password. Output: $output"
		fi
	fi

	if [ $FIELD_MODE_SET -eq 1 ]; then
		if [ "$(get_field_mode)" == "00" ]; then
			set_field_mode '01'
			FIELD_MODE_SET=0
			bmc_reboot_from_dpu
		fi
	fi

	if function_exists post_bmc_components_update; then
		log "INFO: Running post_bmc_components_update from bf.cfg"
		post_bmc_components_update
	fi
}

global_installation_flow()
{
	if function_exists bfb_pre_install; then
		log "INFO: Running bfb_pre_install from bf.cfg"
		bfb_pre_install
	fi

	configure_target_os
	configure_dhcp
	configure_network
	configure_sfs
	configure_ovs
	configure_services
	set_root_password
	configure_rootfs
	# create_initramfs

	configure_grub

	update_uefi_boot_entries

	if [ "X$ENABLE_SFC_HBN" == "Xyes" ] || [ "X$ENABLE_BR_HBN" == "Xyes" ]; then
		stage_sfc_hbn_install
	fi

	update_efi_bootmgr

	if function_exists bfb_modify_os; then
		log "INFO: Running bfb_modify_os from bf.cfg"
		bfb_modify_os
	fi

	if function_exists bfb_custom_action1; then
		log "INFO: Running bfb_custom_action1 from bf.cfg"
		bfb_custom_action1
	fi

	if [ "$UPDATE_ATF_UEFI" == "yes" ]; then
		update_atf_uefi
	fi

	if function_exists bmc_components_update; then
		bmc_components_update
	fi

	if [ "$WITH_NIC_FW_UPDATE" == "yes" ]; then
		update_nic_firmware
	fi

	reset_machine_id

	if function_exists bfb_post_install; then
		log "INFO: Running bfb_post_install from bf.cfg"
		bfb_post_install
	fi

	log "INFO: Installation finished"

	reset_nic_firmware
}

cat >> $LOG << EOF

############ DEBUG INFO (pre-install) ###############
KERNEL: $(uname -r)

LSMOD:
$(lsmod)

NETWORK:
$(ip addr show)

CMDLINE:
$(cat /proc/cmdline)

PARTED:
$(parted -l -s 2> /dev/null)

LSPCI:
$(lspci)

NIC FW INFO:
$($FLINT -d $flint_dev q full 2>&1)

DPU Part Number:
$dpu_part_number

MLXCONFIG:
$(mlxconfig -d $flint_dev -e q 2>&1)
########### DEBUG INFO END ############

EOF

rshlog_path="/sys/devices/platform/MLNXBF04:00/driver/rsh_log"
if [ ! -e "${rshlog_path}" ]; then
  rshlog_path="/sys/devices/platform/MLNXBF04:00/rsh_log"
fi

[ ! -e "${rshlog_path}" ] && log "RSHIM log path doe not exist: $rshlog_path"

global_installation_flow

if [ $RC -eq 0 ]; then
	rlog "`basename $0` finished successfully"
else
	echo "See $LOG"
	rlog "`basename $0` finished with errors"
fi
