#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin

mkdir -p /sandbox /tmp/overlay
cd /sandbox

# Configure virtual NIC if --net monitor is enabled
if [ -d /sys/class/net/eth0 ]; then
    ip link set lo up 2>/dev/null || true
    ip link set eth0 up 2>/dev/null || true
    ip addr add 10.0.2.15/24 dev eth0 2>/dev/null || true
    ip route add default via 10.0.2.2 2>/dev/null || true
    echo "nameserver 10.0.2.3" > /etc/resolv.conf
fi

echo "[EBOX_READY]"

# Extract injected payload from /dev/vda
if [ -b /dev/vda ]; then
    tar -xf /dev/vda -C /sandbox 2>/dev/null || true
fi

TARGET=$(ls -1 /sandbox | head -n 1)

if [ -z "$TARGET" ]; then
    echo "[TELEMETRY][ERROR] No payload found inside sandbox."
    poweroff -f
fi

echo "[TELEMETRY][BOOT] Payload mounted: /sandbox/$TARGET"
chmod +x "/sandbox/$TARGET"

# Snapshot initial filesystem state
find /sandbox /tmp /etc -maxdepth 3 2>/dev/null | sort > /tmp/.fs_before
touch /tmp/.seen_procs

# Background watcher: tracks user-space processes and TCP/UDP sockets in real time
(
    while true; do
        if [ -f /proc/net/tcp ]; then
            awk 'NR>1 && $4!="0A" {print "[TELEMETRY][NET] TCP " $2 " " $3}' /proc/net/tcp
        fi
        if [ -f /proc/net/udp ]; then
            awk 'NR>1 && $3!="00000000:0000" {print "[TELEMETRY][NET] UDP " $2 " " $3}' /proc/net/udp
        fi
        ps -o pid,comm,args 2>/dev/null | tail -n +2 | while read pid comm args; do
            case "$args" in
                \[*) ;;
                *)
                    case "$comm" in
                        ps|awk|grep|tail|sleep|init_monitor.sh|sh) ;;
                        *)
                            key="$pid:$args"
                            if ! grep -Fqx "$key" /tmp/.seen_procs 2>/dev/null; then
                                echo "$key" >> /tmp/.seen_procs
                                echo "[TELEMETRY][PROC] pid=$pid cmd=$args"
                            fi
                            ;;
                    esac
                    ;;
            esac
        done
        sleep 0.2
    done
) &
WATCHER_PID=$!

echo "[TELEMETRY][EXEC] Starting execution..."
echo "--- PAYLOAD STDOUT/STDERR ---"

case "$TARGET" in
    *.py) python3 "/sandbox/$TARGET" 2>&1 || sh "/sandbox/$TARGET" 2>&1 ;;
    *.sh) sh "/sandbox/$TARGET" 2>&1 ;;
    *)    "/sandbox/$TARGET" 2>&1 ;;
esac
EXIT_CODE=$?

echo "--- END OUTPUT (Exit Code: $EXIT_CODE) ---"

kill $WATCHER_PID 2>/dev/null || true

# Snapshot post-execution filesystem to detect dropped/modified files
find /sandbox /tmp /etc -maxdepth 3 2>/dev/null | sort > /tmp/.fs_after
awk 'NR==FNR{a[$0];next} !($0 in a)' /tmp/.fs_before /tmp/.fs_after | while read newfile; do
    case "$newfile" in
        /tmp/.fs_before|/tmp/.fs_after|/tmp/.seen_procs|/etc/resolv.conf) ;;
        *) echo "[TELEMETRY][FS_CREATED] $newfile" ;;
    esac
done

echo "[TELEMETRY][DONE] Execution finished. Destroying VM..."
poweroff -f