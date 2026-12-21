%if 0%{?sle_version} == 150700 && !0%{?is_opensuse}
%global bf_wicked 1
%endif

Name: bf-release
Version: 4.18.0
Release: 1%{?dist}
Summary: BF release information

License: GPLv2/BSD
Url: https://developer.nvidia.com/networking/doca
Group: System Environment/Base
Source: %{name}-%{version}.tar.gz
%if "%_vendor" == "redhat" && 0%{?rhel} < 9
BuildRequires: redhat-lsb-core
%endif
Requires: kexec-tools
Requires: acpid
%if 0%{?bf_wicked}
Requires: grub2
Requires: wicked-service
Requires(post): sysconfig
%else
Requires: grub2-tools
Requires: NetworkManager
%endif
Requires: mlnx-tools
Requires: ethtool
%if !0%{?oraclelinux}
Requires: mlnx-ofa_kernel
%endif
BuildRoot: %{?build_root:%{build_root}}%{!?build_root:/var/tmp/%{name}-%{version}-root}
Vendor: Nvidia
%description
BlueField release files and post-installation configuration

%if 0%{?alinux}
%{!?NETWORKING_TIMEOUT: %global NETWORKING_TIMEOUT 90}
%else
%{!?NETWORKING_TIMEOUT: %global NETWORKING_TIMEOUT 30}
%endif

%define __python %{__python3}

# The build container's /etc/mlnx-release carries the BFB OS label, e.g.
# "..._ubuntu-24.04_64k-cmx" or "..._debian-13_cmx" for CMX images.
# Can be overridden with: --define "bf_platform CMX"
%{!?bf_platform: %global bf_platform %(grep -qiE '[_-]cmx([^[:alnum:]]|$)' /etc/mlnx-release 2> /dev/null && echo CMX)}

%prep
%setup -q

%install

BF_VERSION=""
if [[ -e /etc/mlnx-release && -s /etc/mlnx-release ]]; then
	BF_VERSION=`cat /etc/mlnx-release`
fi

if [ ! -n "$BF_VERSION" ]; then
	BF_BOOTIMG_VERSION=$(rpm -q --queryformat "[%{VERSION}.%{RELEASE}]" $(rpm -q --whatprovides mlxbf-bootimages))
	DOCA_VERSION=$(rpm -q --queryformat "[%{VERSION}]" doca-prime-runtime)
	DIST_NAME=`lsb_release -is`
	BF_VERSION="DOCA_${DOCA_VERSION}_BSP_${BF_BOOTIMG_VERSION}_${DIST_NAME}_${DIST_VERSION}-$(date +%Y%m%d).prod"
fi

install -d %{buildroot}/etc
echo ${BF_VERSION} > %{buildroot}/etc/mlnx-release
%if "%{bf_platform}" != ""
install -d %{buildroot}/etc/nvidia
echo "NVIDIA_PLATFORM=%{bf_platform}" > %{buildroot}/etc/nvidia/platform.conf
%endif

# Tools
install -d %{buildroot}/opt/mellanox/hlk
install -d %{buildroot}/sbin
install -d %{buildroot}/%{_sbindir}

install -m 0755	src/mlnx-pre-hlk     %{buildroot}/opt/mellanox/hlk/mlnx-pre-hlk
install -m 0755	src/mlnx-post-hlk    %{buildroot}/opt/mellanox/hlk/mlnx-post-hlk
install -m 0755	src/kexec_reboot     %{buildroot}/sbin/kexec_reboot
install -m 0755	src/dpu-bmc-upgrade  %{buildroot}/%{_sbindir}/dpu-bmc-upgrade

# Sysctl
install -d %{buildroot}/usr/lib/sysctl.d/
install -m 0644	src/90-bluefield.conf	%{buildroot}/usr/lib/sysctl.d/

# UDEV rules
install -d %{buildroot}/lib/udev/rules.d
# 91-tmfifo_net.rules is created in %post (BF-1/2/3 only)
install -m 0644 src/92-oob_net.rules		%{buildroot}/lib/udev/rules.d
%if "%{bf_platform}" != "CMX"
# CMX has no NODNIC host link
install -m 0644 src/93-nodnic.rules		%{buildroot}/lib/udev/rules.d
%endif

# System services
%if ! 0%{?bf_wicked}
install -d %{buildroot}/etc/systemd/system/NetworkManager-wait-online.service.d
%endif
install -d %{buildroot}/etc/systemd/system/network.service.d
%if ! 0%{?bf_wicked}
install -d %{buildroot}/etc/sysconfig/network-scripts
%endif
%if ! 0%{?oraclelinux}
install -d %{buildroot}/etc/systemd/system/openibd.service.d
install -d %{buildroot}/etc/systemd/system/openvswitch.service.d
install -d %{buildroot}/etc/systemd/system/ovsdb-server.service.d
%endif

%if 0%{?bf_wicked}
# SLES 15 SP7 supports BF4 only. Ship the wicked profiles as RPM configuration.
install -d %{buildroot}/etc/sysconfig/network
cat > %{buildroot}/etc/sysconfig/network/ifcfg-oob_net0 << EOF
STARTMODE='auto'
BOOTPROTO='dhcp'
DHCLIENT_ROUTE_PRIORITY='50'
EOF

%if "%{bf_platform}" != "CMX"
# CMX has no NODNIC host link or DPU BMC.
cat > %{buildroot}/etc/sysconfig/network/ifcfg-nodnic0 << EOF
STARTMODE='auto'
BOOTPROTO='static'
IPADDR='192.168.100.2/30'
EOF
cat > %{buildroot}/etc/sysconfig/network/ifroute-nodnic0 << EOF
default 192.168.100.1 - nodnic0 metric 1025
EOF
# Follow the RHEL BF4 ifcfg profile and inherit the system IPv6 policy.
cat > %{buildroot}/etc/sysconfig/network/ifcfg-vlan4040 << EOF
STARTMODE='auto'
BOOTPROTO='static'
IPADDR='192.168.240.2/29'
ETHERDEVICE='oob_net0'
VLAN_ID='4040'
VLAN='yes'
EOF
%endif

# Keep cloud-init from replacing the BF4 management network configuration.
install -d %{buildroot}/etc/cloud/cloud.cfg.d
cat > %{buildroot}/etc/cloud/cloud.cfg.d/99-bf-network.cfg << EOF
network:
  config: disabled
EOF
%else
# Network interface configuration is created in %%post (BF-version–dependent)
cat > %{buildroot}/etc/systemd/system/NetworkManager-wait-online.service.d/override.conf << EOF
[Service]
ExecStart=
ExecStart=/usr/bin/nm-online -s -q --timeout=%{NETWORKING_TIMEOUT}
EOF
chmod 644 %{buildroot}/etc/systemd/system/NetworkManager-wait-online.service.d/override.conf
%endif

cat > %{buildroot}/etc/systemd/system/network.service.d/override.conf << EOF
[Service]
TimeoutSec=%{NETWORKING_TIMEOUT}sec
EOF
chmod 644 %{buildroot}/etc/systemd/system/network.service.d/override.conf

%if ! 0%{?oraclelinux}
cat > %{buildroot}/etc/systemd/system/openibd.service.d/override.conf << EOF
[Unit]
Wants=openvswitch-switch.service
Before=openvswitch-switch.service

[Service]
TimeoutStartSec=20min
EOF
chmod 644 %{buildroot}/etc/systemd/system/openibd.service.d/override.conf
cat > %{buildroot}/etc/systemd/system/openvswitch.service.d/override.conf << EOF
[Unit]
After=openibd.service
Requires=openibd.service
EOF
chmod 644 %{buildroot}/etc/systemd/system/openvswitch.service.d/override.conf
cat > %{buildroot}/etc/systemd/system/ovsdb-server.service.d/override.conf << EOF
[Unit]
After=openibd.service
Requires=openibd.service
EOF
chmod 644 %{buildroot}/etc/systemd/system/ovsdb-server.service.d/override.conf
%endif

# Oracle Linux requires a longer timeout for rdma-load-modules@infiniband
# due to slower InfiniBand module loading during boot.
%if 0%{?oraclelinux}
install -d "%{buildroot}/etc/systemd/system/rdma-load-modules@infiniband.service.d"
cat > "%{buildroot}/etc/systemd/system/rdma-load-modules@infiniband.service.d/override.conf" << EOF
[Service]
TimeoutStartSec=20min
EOF
chmod 644 %{buildroot}/etc/systemd/system/rdma-load-modules@infiniband.service.d/override.conf
%endif

%if ! 0%{?bf_wicked}
install -d %{buildroot}/etc/NetworkManager/conf.d
install -m 0644 src/40-mlnx.conf		%{buildroot}/etc/NetworkManager/conf.d/
install -m 0644 src/45-mlnx-dns.conf	%{buildroot}/etc/NetworkManager/conf.d/
%endif

%if 0%{?oraclelinux}
install -d %{buildroot}/etc/dracut.conf.d
cat > %{buildroot}/etc/dracut.conf.d/mlnx.conf << EOF
omit_drivers+=" mlx5_core mlx5_ib ib_umad "
omit_dracutmodules+=" rdma rdma-load-modules@infiniband.service rdma-load-modules@rdma.service rdma-load-modules@roce.service "
EOF
chmod 644 %{buildroot}/etc/dracut.conf.d/mlnx.conf
%endif

install -d %{buildroot}/etc/mellanox
install -m 0644 src/mlnx-bf.conf	%{buildroot}/etc/mellanox
install -m 0644 src/mlnx-ovs.conf	%{buildroot}/etc/mellanox

install -d %{buildroot}/etc/acpi/actions/
install -m 0755 src/rebootcontrol	%{buildroot}/etc/acpi/actions/
install -m 0755 src/bf-upgrade		%{buildroot}/etc/acpi/actions/
cp -a src/bf-upgrade.env			%{buildroot}/etc/acpi/actions/

install -d %{buildroot}/etc/acpi/events/
install -m 0644 src/mlnx-powerconf	%{buildroot}/etc/acpi/events/
install -m 0644 src/mlnx-lidconf	%{buildroot}/etc/acpi/events/

install -d %{buildroot}/etc/systemd/logind.conf.d/
install -m 0644 src/lid.conf		%{buildroot}/etc/systemd/logind.conf.d/

# mlnx-snap
install -d %{buildroot}/opt/mellanox/mlnx_snap/exec_files
install -m 0755	src/network_admin.py %{buildroot}/opt/mellanox/mlnx_snap/exec_files/network_admin.py
install -m 0755	src/bfb_admin.py     %{buildroot}/opt/mellanox/mlnx_snap/exec_files/bfb_admin.py
install -m 0755	src/bfb_tool.py      %{buildroot}/opt/mellanox/mlnx_snap/exec_files/bfb_tool.py

# K8s
install -d %{buildroot}/var/lib/kubelet
install -d %{buildroot}/etc/kubelet.d/
install -d %{buildroot}/usr/lib/systemd/system/kubelet.service.d
install -d %{buildroot}/usr/lib/systemd/system/containerd.service.d
install -d %{buildroot}/etc/cni/net.d
install -d %{buildroot}/etc/containerd

install -m 0644 src/config.toml      %{buildroot}/etc/containerd/config-mlnx.toml
install -m 0644	src/90-containerd-mlnx-config.conf %{buildroot}/usr/lib/systemd/system/containerd.service.d/90-containerd-mlnx-config.conf
install -m 0644	src/90-kubelet-bluefield.conf %{buildroot}/usr/lib/systemd/system/kubelet.service.d/90-kubelet-bluefield.conf
install -m 0644	src/99-loopback.conf %{buildroot}/etc/cni/net.d/99-loopback.conf
install -m 0644	src/crictl.yaml      %{buildroot}/etc/crictl.yaml
install -m 0644	src/config.yaml      %{buildroot}/var/lib/kubelet/config.yaml
install -d %{buildroot}/usr/bin
install -d %{buildroot}/%{_datadir}/%{name}
install -m 0644 src/91-tmfifo_net.rules		%{buildroot}/%{_datadir}/%{name}/

# BFB Info
install -m 0755	src/bf-info           %{buildroot}/usr/bin/bf-info

# OOB link recovery (BlueField-4)
install -d %{buildroot}/usr/lib/systemd/system
install -m 0755	src/oob-link-recover.sh      %{buildroot}%{_sbindir}/oob-link-recover.sh
install -m 0644	src/oob-link-recover.service %{buildroot}/usr/lib/systemd/system/oob-link-recover.service

%if 0%{?bf_wicked}
install -d %{buildroot}/usr/lib/systemd/system/oob-link-recover.service.d
cat > %{buildroot}/usr/lib/systemd/system/oob-link-recover.service.d/10-wicked.conf << EOF
[Unit]
After=wicked.service
EOF
%endif

%post
%if 0%{?bf_wicked}
%if "%{bf_platform}" != "CMX"
# Prefer DHCP DNS and use the nodnic0 resolver only as a fallback.
# Keep administrator settings and leave upgrades untouched.
config=/etc/sysconfig/network/config
auto_policy="^[[:space:]]*NETCONFIG_DNS_POLICY=(\"auto\"|'auto'|auto)[[:space:]]*$"
if [ "$1" -eq 1 ] && [ -f "$config" ] && grep -Eq "$auto_policy" "$config"; then
    empty_dns="^[[:space:]]*NETCONFIG_DNS_STATIC_SERVERS=(\"\"|'')?[[:space:]]*$"
    if ! grep -q '^[[:space:]]*NETCONFIG_DNS_STATIC_SERVERS=' "$config"; then
        echo 'NETCONFIG_DNS_STATIC_SERVERS=""' >> "$config"
    fi
    if grep -Eq "$empty_dns" "$config"; then
        sed -i -E -e "s/$empty_dns/NETCONFIG_DNS_STATIC_SERVERS=\"192.168.100.1\"/" \
                  -e "s/$auto_policy/NETCONFIG_DNS_POLICY=\"STATIC_FALLBACK *\"/" "$config"
    fi
fi
%endif
%else
# Network interface configuration
# Runs on both install ($1=1) and upgrade ($1=2).
# On upgrade from older bf-release that shipped these files in %%files,
# RPM deletes the old-version files during cleanup — we must recreate them.
# Each file is created only if it does not already exist, to avoid
# clobbering user customizations.
# tmfifo_net0 exists on BlueField-1/2/3; nodnic0 on BlueField-4; oob_net0 on all.

# BlueField-1/2/3: tmfifo_net udev rule
if [ ! -f /lib/udev/rules.d/91-tmfifo_net.rules ]; then
    install -m 0644 /usr/share/%{name}/91-tmfifo_net.rules /lib/udev/rules.d/
fi

%if 0%{?alinux}
NM_CONN_DIR=/etc/NetworkManager/system-connections

# BlueField-1/2/3: tmfifo_net0
if [ ! -f ${NM_CONN_DIR}/tmfifo_net0-static.nmconnection ]; then
cat > ${NM_CONN_DIR}/tmfifo_net0-static.nmconnection << EOF
[connection]
id=tmfifo_net0-static
type=ethernet
interface-name=tmfifo_net0

[ipv4]
address1=192.168.100.2/30,192.168.100.1
dns=192.168.100.1;
method=manual
route-metric=1025

[ipv6]
addr-gen-mode=default
method=disabled

[proxy]
EOF
chmod 600 ${NM_CONN_DIR}/tmfifo_net0-static.nmconnection
fi

# BlueField-4: nodnic0 (Host-to-Grace interface)
if [ ! -f ${NM_CONN_DIR}/nodnic0-static.nmconnection ]; then
cat > ${NM_CONN_DIR}/nodnic0-static.nmconnection << EOF
[connection]
id=nodnic0-static
type=ethernet
interface-name=nodnic0

[ipv4]
address1=192.168.100.2/30,192.168.100.1
dns=192.168.100.1;
method=manual
route-metric=1025

[ipv6]
addr-gen-mode=default
method=disabled

[proxy]
EOF
chmod 600 ${NM_CONN_DIR}/nodnic0-static.nmconnection
fi

# BlueField-4: vlan4040 on oob_net0 for BMC communication
if [ ! -f ${NM_CONN_DIR}/vlan4040.nmconnection ]; then
cat > ${NM_CONN_DIR}/vlan4040.nmconnection << EOF
[connection]
id=vlan4040
type=vlan
interface-name=vlan4040

[vlan]
id=4040
parent=oob_net0

[ipv4]
address1=192.168.240.2/29
method=manual

[ipv6]
addr-gen-mode=default
method=disabled

[proxy]
EOF
chmod 600 ${NM_CONN_DIR}/vlan4040.nmconnection
fi

# oob_net0
if [ ! -f ${NM_CONN_DIR}/oob_net0-dhcp.nmconnection ]; then
cat > ${NM_CONN_DIR}/oob_net0-dhcp.nmconnection << EOF
[connection]
id=oob_net0-dhcp
type=ethernet
interface-name=oob_net0

[ipv4]
method=auto
route-metric=50

[ipv6]
addr-gen-mode=default
method=disabled
route-metric=50

[proxy]
EOF
chmod 600 ${NM_CONN_DIR}/oob_net0-dhcp.nmconnection
fi

# On real hardware, remove configs irrelevant to the detected BF version
if (lspci -nD 2> /dev/null | grep -q 15b3:a2d[26c]); then
    # BlueField-1/2/3: remove BF4-only configs
    /bin/rm -f ${NM_CONN_DIR}/nodnic0-static.nmconnection
    /bin/rm -f ${NM_CONN_DIR}/vlan4040.nmconnection
elif (lspci -nD 2> /dev/null | grep -q 15b3:); then
    # BlueField-4: remove BF1/2/3-only configs
    /bin/rm -f /lib/udev/rules.d/91-tmfifo_net.rules
    /bin/rm -f ${NM_CONN_DIR}/tmfifo_net0-static.nmconnection
fi

# CMX has no DPU BMC and no NODNIC host link
if grep -qs '^NVIDIA_PLATFORM=CMX$' /etc/nvidia/platform.conf; then
    /bin/rm -f ${NM_CONN_DIR}/nodnic0-static.nmconnection
    /bin/rm -f ${NM_CONN_DIR}/vlan4040.nmconnection
    /bin/rm -f /lib/udev/rules.d/93-nodnic.rules
fi

# Disable cloud-init network configuration to prevent it from
# overwriting NetworkManager connection files on every boot.
mkdir -p /etc/cloud/cloud.cfg.d
cat > /etc/cloud/cloud.cfg.d/99-bf-network.cfg << EOF
network:
  config: disabled
EOF

%else

# BlueField-1/2/3: tmfifo_net0
if [ ! -f /etc/sysconfig/network-scripts/ifcfg-tmfifo_net0 ]; then
cat > /etc/sysconfig/network-scripts/ifcfg-tmfifo_net0 << EOF
TYPE=Ethernet
BOOTPROTO=none
IPADDR=192.168.100.2
PREFIX=30
DNS1=192.168.100.1
NAME=tmfifo_net0
DEVICE=tmfifo_net0
ONBOOT=yes
GATEWAY=192.168.100.1
IPV4_ROUTE_METRIC=1025
EOF
fi

# BlueField-4: nodnic0 (Host-to-Grace interface)
if [ ! -f /etc/sysconfig/network-scripts/ifcfg-nodnic0 ]; then
cat > /etc/sysconfig/network-scripts/ifcfg-nodnic0 << EOF
TYPE=Ethernet
BOOTPROTO=none
IPADDR=192.168.100.2
PREFIX=30
DNS1=192.168.100.1
NAME=nodnic0
DEVICE=nodnic0
ONBOOT=yes
GATEWAY=192.168.100.1
IPV4_ROUTE_METRIC=1025
EOF
fi

# BlueField-4: vlan4040 on oob_net0 for BMC communication
if [ ! -f /etc/sysconfig/network-scripts/ifcfg-vlan4040 ]; then
cat > /etc/sysconfig/network-scripts/ifcfg-vlan4040 << EOF
VLAN=yes
VLAN_ID=4040
PHYSDEV=oob_net0
TYPE=Vlan
NAME=vlan4040
DEVICE=vlan4040
ONBOOT=yes
BOOTPROTO=none
IPADDR=192.168.240.2
PREFIX=29
EOF
fi

# oob_net0
if [ ! -f /etc/sysconfig/network-scripts/ifcfg-oob_net0 ]; then
cat > /etc/sysconfig/network-scripts/ifcfg-oob_net0 << EOF
NAME="oob_net0"
DEVICE="oob_net0"
NM_CONTROLLED="yes"
PEERDNS="yes"
ONBOOT="yes"
BOOTPROTO="dhcp"
TYPE=Ethernet
IPV4_ROUTE_METRIC=50
EOF
fi

# On real hardware, remove configs irrelevant to the detected BF version
if (lspci -nD 2> /dev/null | grep -q 15b3:a2d[26c]); then
    # BlueField-1/2/3: remove BF4-only configs
    /bin/rm -f /etc/sysconfig/network-scripts/ifcfg-nodnic0
    /bin/rm -f /etc/sysconfig/network-scripts/ifcfg-vlan4040
elif (lspci -nD 2> /dev/null | grep -q 15b3:); then
    # BlueField-4: remove BF1/2/3-only configs
    /bin/rm -f /lib/udev/rules.d/91-tmfifo_net.rules
    /bin/rm -f /etc/sysconfig/network-scripts/ifcfg-tmfifo_net0
fi

# CMX has no DPU BMC and no NODNIC host link
if grep -qs '^NVIDIA_PLATFORM=CMX$' /etc/nvidia/platform.conf; then
    /bin/rm -f /etc/sysconfig/network-scripts/ifcfg-nodnic0
    /bin/rm -f /etc/sysconfig/network-scripts/ifcfg-vlan4040
    /bin/rm -f /lib/udev/rules.d/93-nodnic.rules
fi

%endif
%endif

# Install and not Upgrade
if [ $1 -eq 1 ]; then

if [ -e /usr/bin/ofed_info ]; then
    if (grep -q OFED-internal /usr/bin/ofed_info > /dev/null 2>&1); then
        ofed_version=`ofed_info -n`
        ofed_minor=${ofed_version#*-}
        fw_minor=`rpm -q --queryformat "%{RELEASE}" mlnx-fw-updater 2> /dev/null 2>&1 | cut -d '-' -f 2`
        fw_sub_minor=`echo $fw_minor | cut -d '.' -f -3`
        if [ "$ofed_minor" == "$fw_sub_minor" ]; then
            ofed_version=${ofed_version}.`echo $fw_minor | cut -d '.' -f 4`
        fi
        sed -i -r -e "s/^(OFED)(.*)(-[0-9]*.*-[0-9]*.*):/MLNX_OFED_LINUX-${ofed_version} (\1\3):\n/" /usr/bin/ofed_info
        sed -i -r -e "s/(.*then echo) (.*):(.*)/\1 MLNX_OFED_LINUX-${ofed_version}: \3/" /usr/bin/ofed_info
        sed -i -r -e "s/(.*X-n\" ]; then echo) (.*)(; exit.*)/\1 ${ofed_version} \3/" /usr/bin/ofed_info
        sed -i -e "s/OFED-internal/MLNX_OFED_LINUX/g" /usr/bin/ofed_info
    fi
fi

# Use mlxconfig instead of mstconfig to support BF2
if [ -x /usr/bin/mlxconfig ]; then
    sed -i -e "s/mstconfig/mlxconfig/g" /sbin/mlnx_bf_configure /sbin/mlnx-sf
fi

if [ -e /etc/default/grub ]; then
	# Show grub menu and set a timeout
	sed -i 's/.*GRUB_TIMEOUT_STYLE=.*/GRUB_TIMEOUT_STYLE=countdown/' /etc/default/grub
	if ! (grep -q GRUB_TIMEOUT_STYLE /etc/default/grub); then
		echo "GRUB_TIMEOUT_STYLE=countdown" >> /etc/default/grub
	fi
	perl -ni -e 'print unless /GRUB_RECORDFAIL_TIMEOUT/' /etc/default/grub
	sed -i 's/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=2\nGRUB_RECORDFAIL_TIMEOUT=2/' /etc/default/grub
	sed -i -r -e 's/(GRUB_ENABLE_BLSCFG=).*/\1false/' /etc/default/grub
	sed -i 's/GRUB_RECORDFAIL_TIMEOUT:-30/GRUB_RECORDFAIL_TIMEOUT:-2/' /etc/grub.d/00_header

	# Use console
	sed -i 's/.*GRUB_TERMINAL=.*/GRUB_TERMINAL=console/' /etc/default/grub
fi

# Linux: use console and set a sensible date on boot (the later is important
# when resizing the partitions on first boot).
sed -i \
    -e 's/^GRUB_CMDLINE_LINUX=.*/GRUB_CMDLINE_LINUX="console=hvc0 console=ttyAMA0 earlycon=pl011,0x01000000 fixrtc iommu.passthrough=1"/' \
    -e 's/^GRUB_CMDLINE_LINUX_DEFAULT=.*/GRUB_CMDLINE_LINUX_DEFAULT=""/' \
    /etc/default/grub

perl -ni -e 'print unless /GRUB_DISABLE_LINUX_UUID/' /etc/default/grub
echo "GRUB_DISABLE_LINUX_UUID=false" >> /etc/default/grub

if [ -d /etc/default/grub.d ]; then
    echo "GRUB_DISABLE_OS_PROBER=true" > /etc/default/grub.d/10-disableos-prober.cfg
fi

if [ -e /etc/default/networking ]; then
    sed -i -r -e "s/.*WAIT_ONLINE_TIMEOUT.*/WAIT_ONLINE_TIMEOUT=5/" /etc/default/networking
fi

# Disable kexec
if [ -e /etc/default/kexec ]; then
	sed -i -r -e "s/(LOAD_KEXEC=).*/\1false/;s/(USE_GRUB_CONFIG=).*/\1true/" /etc/default/kexec
fi

# Verify/copy udev rules
rule82=`/bin/ls -1 /usr/share/doc/mlnx-ofa_kernel*/82-net-setup-link.rules 2> /dev/null`
if [ -n "$rule82" ]; then
	mkdir -p /lib/udev/rules.d
	/bin/rm -f /lib/udev/rules.d/82-net-setup-link.rules
	/bin/rm -f /etc/udev/rules.d/82-net-setup-link.rules
	install -m 0644 $rule82 /lib/udev/rules.d/82-net-setup-link.rules
fi

vf_net=`/bin/ls -1 /usr/share/doc/mlnx-ofa_kernel*/vf-net-link-name.sh 2> /dev/null`
if [ -n "$vf_net" ]; then
	mkdir -p /etc/infiniband
	/bin/rm -f /etc/infiniband/vf-net-link-name.sh
	install -m 0755 $vf_net /etc/infiniband/vf-net-link-name.sh
	# Add a workaround for the port names staring with c<n>
	sed -i  -e 's@^PORT_NAME=$1@PORT_NAME=`echo ${1} | sed -e "s/c[[:digit:]]\\+//"`@' /etc/infiniband/vf-net-link-name.sh
fi

enable_service()
{
    service_name=$1

    if ! (systemctl list-unit-files 2>&1 | grep -w ^$service_name); then
        return
    fi
    systemctl unmask $service_name || true
    systemctl enable $service_name || true
}

disable_service()
{
    service_name=$1

    if ! (systemctl list-unit-files 2>&1 | grep -w ^$service_name); then
        return
    fi
    systemctl disable $service_name || true
}

# Enable tmpfs in /tmp
enable_service tmp.mount

%if 0%{?bf_wicked}
enable_service wicked.service
%else
enable_service NetworkManager.service
enable_service NetworkManager-wait-online.service
%endif
enable_service acpid.service
enable_service openibd
enable_service network
enable_service mlnx_snap
enable_service mst
enable_service openvswitch.service
enable_service watchdog.service
# Enable ipmi services
enable_service mlx_ipmid.service
enable_service set_emu_param.service
enable_service kdump.service
enable_service oob-link-recover.service

disable_service openvswitch-ipsec
disable_service ibacm.service
disable_service opensmd.service
disable_service strongswan-starter.service

fi # END: Install and not upgrade

# Reapply the watchdog boot default on upgrade while honoring systemd masks.
if [ "$1" -gt 1 ]; then
    case "$(systemctl is-enabled watchdog.service 2>/dev/null)" in
        disabled|enabled-runtime)
            systemctl enable watchdog.service ||
                echo "bf-release: failed to enable watchdog.service" >&2
            ;;
    esac
fi

# Preload the TPM grub module on both install and upgrade so that
# systems upgrading from an older bf-release also pick it up.
if [ -e /etc/default/grub ]; then
    if ! grep -q 'GRUB_PRELOAD_MODULES.*tpm' /etc/default/grub; then
        echo 'GRUB_PRELOAD_MODULES="$GRUB_PRELOAD_MODULES tpm"' >> /etc/default/grub
    fi
fi

# RHCOS owns these paths via Ignition / MachineConfigOperator;
# remove them on every install/upgrade so we don't conflict.
# RHCOS reports ID=rhel, so VARIANT_ID is the real discriminator.
if [ -e /etc/os-release ]; then
    . /etc/os-release
    if [ "${VARIANT_ID}" = "coreos" ]; then
        /bin/rm -f /etc/sysconfig/network-scripts/ifcfg-tmfifo_net0 \
              /etc/sysconfig/network-scripts/ifcfg-oob_net0 \
              /etc/NetworkManager/conf.d/40-mlnx.conf \
              /etc/NetworkManager/conf.d/45-mlnx-dns.conf \
              /etc/containerd/config-mlnx.toml \
              /usr/lib/systemd/system/containerd.service.d/90-containerd-mlnx-config.conf \
              /usr/lib/systemd/system/kubelet.service.d/90-kubelet-bluefield.conf \
              /etc/cni/net.d/99-loopback.conf \
              /etc/crictl.yaml \
              /var/lib/kubelet/config.yaml
    fi
fi

%files
/etc/mlnx-release
%if "%{bf_platform}" != ""
%dir /etc/nvidia
/etc/nvidia/platform.conf
%endif

%dir /etc/acpi/events/
/etc/acpi/events/mlnx-powerconf
/etc/acpi/events/mlnx-lidconf

%dir /etc/acpi/actions/
/etc/acpi/actions/rebootcontrol
/etc/acpi/actions/bf-upgrade
%dir /etc/acpi/actions/bf-upgrade.env
/etc/acpi/actions/bf-upgrade.env/*

%dir /etc/systemd/logind.conf.d/
/etc/systemd/logind.conf.d/lid.conf

%dir /opt/mellanox/hlk
/opt/mellanox/hlk/*

/sbin/kexec_reboot
%{_sbindir}/dpu-bmc-upgrade

/usr/lib/sysctl.d/*
/lib/udev/rules.d/*
%{_datadir}/%{name}/91-tmfifo_net.rules
%if 0%{?bf_wicked}
%config(noreplace) /etc/cloud/cloud.cfg.d/99-bf-network.cfg
%dir /etc/sysconfig/network
%config(noreplace) /etc/sysconfig/network/ifcfg-oob_net0
%if "%{bf_platform}" != "CMX"
%config(noreplace) /etc/sysconfig/network/ifcfg-nodnic0
%config(noreplace) /etc/sysconfig/network/ifroute-nodnic0
%config(noreplace) /etc/sysconfig/network/ifcfg-vlan4040
%endif
/usr/lib/systemd/system/oob-link-recover.service.d
%else
%dir /etc/sysconfig/network-scripts
# Ghost entries: these files are created in %%post (BF-version-dependent)
# but were shipped in %%files by older bf-release versions. Marking them
# %%ghost prevents RPM from deleting them during upgrade cleanup.
%ghost /lib/udev/rules.d/91-tmfifo_net.rules
%if 0%{?alinux}
%ghost /etc/NetworkManager/system-connections/tmfifo_net0-static.nmconnection
%ghost /etc/NetworkManager/system-connections/oob_net0-dhcp.nmconnection
%ghost /etc/NetworkManager/system-connections/nodnic0-static.nmconnection
%ghost /etc/NetworkManager/system-connections/vlan4040.nmconnection
%else
%ghost /etc/sysconfig/network-scripts/ifcfg-tmfifo_net0
%ghost /etc/sysconfig/network-scripts/ifcfg-oob_net0
%ghost /etc/sysconfig/network-scripts/ifcfg-nodnic0
%ghost /etc/sysconfig/network-scripts/ifcfg-vlan4040
%endif
/etc/systemd/system/NetworkManager-wait-online.service.d/override.conf
%endif
/etc/systemd/system/network.service.d/override.conf
%if ! 0%{?oraclelinux}
/etc/systemd/system/openibd.service.d/override.conf
/etc/systemd/system/openvswitch.service.d/override.conf
/etc/systemd/system/ovsdb-server.service.d/override.conf
%endif
%if ! 0%{?bf_wicked}
/etc/NetworkManager/conf.d/*
%endif
%if 0%{?oraclelinux}
/etc/dracut.conf.d/mlnx.conf
/etc/systemd/system/rdma-load-modules@infiniband.service.d/override.conf
%endif

%dir /etc/mellanox
/etc/mellanox/*

%dir /opt/mellanox/mlnx_snap/exec_files
/opt/mellanox/mlnx_snap/exec_files/*

%dir /var/lib/kubelet
%dir /etc/kubelet.d

/usr/lib/systemd/system/kubelet.service.d/90-kubelet-bluefield.conf
/usr/lib/systemd/system/containerd.service.d/90-containerd-mlnx-config.conf

%dir /etc/cni/net.d
/etc/cni/net.d/99-loopback.conf

/etc/crictl.yaml

%dir /etc/containerd
/etc/containerd/config-mlnx.toml

/var/lib/kubelet/config.yaml

/usr/bin/bf-info

%{_sbindir}/oob-link-recover.sh
/usr/lib/systemd/system/oob-link-recover.service

%changelog
* Wed Sep 09 2026 Vladimir Sokolovsky <vlad@nvidia.com>
- spec: add Alinux support using NetworkManager nmconnection files
- Add RedFish OS args to the kernel boot parameters

* Sun Sep 06 2026 zeeve-nvidia <83271264+zeeve-nvidia@users.noreply.github.com>
- Merge pull request #101 from SaherH/replace-ofed-info

* Fri Sep 04 2026 Vladimir Sokolovsky <vlad@nvidia.com>
- Remove biosdevname=0 and net.ifnames=0 boot parameters

* Thu Sep 03 2026 Vladimir Sokolovsky <vlad@nvidia.com>
- bf-release.spec: install all network configs unconditionally in %%post
- Switch netplan renderer from NetworkManager to networkd
- debian/postinst: Create dracut.conf.d directory before writing config
- mlnx-bf.conf: Disable parallel switchdev by default
- bfiso-post-install.sh: Make driver_async_probe configurable via bf.cfg

* Thu Sep 03 2026 Saher Hajji <shajji@nvidia.com>
- bf-info: replace ofed_info usage
