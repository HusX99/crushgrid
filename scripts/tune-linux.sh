#!/usr/bin/env bash
set -euo pipefail

ORIG_ARGS=("$@")
PERSIST=0
STATUS_ONLY=0
REVERT=0
JUMBO_IF=""
WIFI_IF=""

SYSCTL_CONF="/etc/sysctl.d/99-squiz-archive.conf"
MODULES_CONF="/etc/modules-load.d/99-squiz-archive.conf"
NM_CONF_PREFIX="/etc/NetworkManager/conf.d/99-squiz-wifi-powersave"
NM_MAC_CONF_PREFIX="${NM_CONF_PREFIX}-mac"
NM_LEGACY_CONF="${NM_CONF_PREFIX}.conf"
STATE_DIR="/var/lib/crushgrid"
STATE_FILE="${STATE_DIR}/tune-state.tsv"
REVERT_DONE_FILE="${STATE_DIR}/revert-completed.tsv"
REVERT_INPROG_FILE="${STATE_DIR}/revert-inprogress.tsv"
LOCK_FILE="${STATE_DIR}/tune.lock"

usage() {
  cat <<'EOF'
Usage: tune-linux.sh [OPTIONS]

Configure Linux TCP stack parameters (BBR, fq, 16 MiB autotuning buffers) for squiz-archive.

Options:
  --persist          Persist sysctl settings, kernel modules, and NM Wi-Fi config across reboots
  --jumbo <iface>    Set MTU 9000 on a wired Ethernet interface (runtime only; requires switch support)
  --wifi <iface>     Disable Wi-Fi power_save on a wireless interface
  --revert           Remove persisted drop-in configs and restore saved pre-tune runtime baseline
  --status           Print current kernel TCP settings (no root required)
  -h, --help         Show this help
EOF
}

find_bin() {
  local name="$1"
  PATH="$PATH:/usr/sbin:/sbin" command -v "$name" 2>/dev/null || true
}

if [[ "${CRUSHGRID_TUNE_LIB_ONLY:-0}" != "1" ]]; then
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --persist) PERSIST=1; shift ;;
      --status) STATUS_ONLY=1; shift ;;
      --revert) REVERT=1; shift ;;
      --jumbo)
        [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Error: --jumbo requires an interface name" >&2; exit 1; }
        JUMBO_IF="$2"; shift 2
        ;;
      --wifi)
        [[ $# -ge 2 && -n "${2:-}" ]] || { echo "Error: --wifi requires an interface name" >&2; exit 1; }
        WIFI_IF="$2"; shift 2
        ;;
      -h|--help) usage; exit 0 ;;
      *) echo "Error: unknown argument '$1'" >&2; usage >&2; exit 1 ;;
    esac
  done
fi

SYSCTL_BIN="$(find_bin sysctl)"
MODPROBE_BIN="$(find_bin modprobe)"
IP_BIN="$(find_bin ip)"
PYTHON3_BIN="$(find_bin python3)"
ETHTOOL_BIN="$(find_bin ethtool)"
FLOCK_BIN="$(find_bin flock)"

if [[ "${CRUSHGRID_TUNE_LIB_ONLY:-0}" != "1" ]]; then
  if [[ -z "$SYSCTL_BIN" ]]; then
    echo "Error: sysctl not found in PATH, /usr/sbin, or /sbin" >&2
    exit 1
  fi
fi

show_status() {
  "$SYSCTL_BIN" \
    net.core.default_qdisc \
    net.ipv4.tcp_congestion_control \
    net.core.rmem_max \
    net.core.wmem_max \
    net.ipv4.tcp_rmem \
    net.ipv4.tcp_wmem \
    net.ipv4.tcp_slow_start_after_idle \
    net.ipv4.tcp_mtu_probing \
    net.ipv4.tcp_notsent_lowat 2>/dev/null || true
}

if [[ "$STATUS_ONLY" -eq 1 ]]; then
  show_status
  exit 0
fi

if [[ "${CRUSHGRID_TUNE_LIB_ONLY:-0}" != "1" ]]; then
  if [[ "$EUID" -ne 0 ]]; then
    echo "Run as root: sudo $0 ${ORIG_ARGS[*]:-}" >&2
    exit 1
  fi
fi

if [[ "$REVERT" -eq 0 ]]; then
  if [[ -n "$WIFI_IF" && ! "$WIFI_IF" =~ ^[a-zA-Z0-9._-]+$ ]]; then
    echo "Error: invalid Wi-Fi interface name '$WIFI_IF'" >&2
    exit 1
  fi
  if [[ -n "$JUMBO_IF" && ! "$JUMBO_IF" =~ ^[a-zA-Z0-9._-]+$ ]]; then
    echo "Error: invalid Ethernet interface name '$JUMBO_IF'" >&2
    exit 1
  fi
fi

if [[ "${CRUSHGRID_TUNE_LIB_ONLY:-0}" != "1" && -z "$FLOCK_BIN" ]]; then
  echo "Error: flock not found in PATH, /usr/sbin, or /sbin" >&2
  exit 1
fi

verify_safe_state_dir() {
  local expected_uid="0"
  if [[ "${CRUSHGRID_TUNE_LIB_ONLY:-0}" == "1" ]]; then
    expected_uid="$EUID"
  fi
  if [[ -L "$STATE_DIR" || ! -d "$STATE_DIR" ]]; then
    echo "Error: unsafe state directory '$STATE_DIR' (must be a real directory, not a symlink)" >&2
    exit 1
  fi
  local stat_info owner mode
  stat_info="$(stat -c '%u %a' "$STATE_DIR" 2>/dev/null || true)"
  owner="${stat_info%% *}"
  mode="${stat_info#* }"
  if [[ "$owner" != "$expected_uid" || ! "$mode" =~ ^[0-7]+$ ]]; then
    echo "Error: unsafe state directory '$STATE_DIR' (owner='${owner:-unknown}', expected root)" >&2
    exit 1
  fi
  if (( (8#$mode & 0077) != 0 )); then
    echo "Error: unsafe state directory '$STATE_DIR' permissions '$mode' (expected 0700)" >&2
    exit 1
  fi
}

verify_safe_state_file_path() {
  local p="$1"
  local expected_uid="0"
  if [[ "${CRUSHGRID_TUNE_LIB_ONLY:-0}" == "1" ]]; then
    expected_uid="$EUID"
  fi
  if [[ -L "$p" ]]; then
    echo "Error: refusing to open symlink state path '$p'" >&2
    exit 1
  fi
  if [[ -e "$p" ]]; then
    if [[ ! -f "$p" ]]; then
      echo "Error: refusing to open non-regular state path '$p'" >&2
      exit 1
    fi
    local stat_info owner mode
    stat_info="$(stat -c '%u %a' "$p" 2>/dev/null || true)"
    owner="${stat_info%% *}"
    mode="${stat_info#* }"
    if [[ "$owner" != "$expected_uid" || ! "$mode" =~ ^[0-7]+$ ]] || (( (8#$mode & 0077) != 0 )); then
      echo "Error: refusing to open unsafe state file '$p' (owner='${owner:-unknown}', mode='${mode:-unknown}')" >&2
      exit 1
    fi
  fi
}

ensure_state_dir() {
  if [[ -L "$STATE_DIR" ]]; then
    echo "Error: refusing to use symlink state directory '$STATE_DIR'" >&2
    exit 1
  fi
  if [[ -e "$STATE_DIR" ]]; then
    verify_safe_state_dir
  else
    local parent_dir="${STATE_DIR%/*}"
    if [[ -n "$parent_dir" && -L "$parent_dir" ]]; then
      echo "Error: refusing to create state directory under symlink parent '$parent_dir'" >&2
      exit 1
    fi
    # shellcheck disable=SC2174
    ( umask 077 && mkdir -p -m 700 "$STATE_DIR" )
    verify_safe_state_dir
  fi
}

acquire_tune_lock() {
  ensure_state_dir
  verify_safe_state_file_path "$LOCK_FILE"
  local old_umask
  old_umask="$(umask)"
  umask 077
  exec 9>>"$LOCK_FILE"
  umask "$old_umask"
  verify_safe_state_file_path "$LOCK_FILE"
  "$FLOCK_BIN" -x 9
  verify_safe_state_file_path "$STATE_FILE"
  verify_safe_state_file_path "$REVERT_DONE_FILE"
}

normalize_iface_identity() {
  local raw="$1"
  raw="${raw#ifindex=*;}"
  if [[ "$raw" == addr=*";"* ]]; then
    raw="perm=${raw#addr=}"
  fi
  case "$raw" in
    "perm=;"*|"")
      return 1
      ;;
    perm=?*";usb="?*|perm=?*";dev="*)
      printf '%s' "$raw"
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

has_baseline_entry() {
  local kind="$1"
  local key="$2"
  local ident="${3:-}"
  [[ -f "$STATE_FILE" ]] || return 1
  if [[ -n "$ident" ]]; then
    local norm_ident=""
    norm_ident="$(normalize_iface_identity "$ident" 2>/dev/null || printf '%s' "$ident")"
    MATCH_KIND="$kind" MATCH_KEY="$key" MATCH_ID="$norm_ident" awk -F '\t' '
      BEGIN {
        k = ENVIRON["MATCH_KIND"]
        n = ENVIRON["MATCH_KEY"]
        id = ENVIRON["MATCH_ID"]
      }
      $1 == k {
        fid = $4
        sub(/^ifindex=[^;]*;/, "", fid)
        sub(/^addr=/, "perm=", fid)
        if ((fid != "" && fid == id) || (fid == "" && $2 == n)) {
          found = 1
          exit
        }
      }
      END { exit(found ? 0 : 1) }
    ' "$STATE_FILE"
  else
    MATCH_KIND="$kind" MATCH_KEY="$key" awk -F '\t' '
      BEGIN { k = ENVIRON["MATCH_KIND"]; n = ENVIRON["MATCH_KEY"] }
      $1 == k && $2 == n { found = 1; exit }
      END { exit(found ? 0 : 1) }
    ' "$STATE_FILE"
  fi
}

is_valid_perm_mac() {
  local mac="$1"
  [[ "$mac" =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ && "$mac" != "00:00:00:00:00:00" ]]
}

get_iface_perm_addr() {
  local iface="$1"
  local mac=""
  # Use interface-specific permanent MAC sources ONLY (never wiphy/phy80211/macaddress,
  # which is shared across multiple virtual interfaces on the same Wi-Fi radio).
  # 1. Driver-reported permanent MAC via ethtool -P
  if [[ -n "$ETHTOOL_BIN" ]]; then
    mac="$("$ETHTOOL_BIN" -P "$iface" 2>/dev/null | awk '{print tolower($NF); exit}' || true)"
    if is_valid_perm_mac "$mac"; then
      printf '%s' "$mac"
      return 0
    fi
  fi
  # 2. Netlink IFLA_PERM_ADDRESS reported by `ip -o link show` when MAC is cloned/randomized
  if [[ -n "$IP_BIN" ]]; then
    mac="$("$IP_BIN" -o link show dev "$iface" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="permaddr"){print tolower($(i+1)); exit}}' || true)"
    if is_valid_perm_mac "$mac"; then
      printf '%s' "$mac"
      return 0
    fi
  fi
  # 3. Current sysfs address ONLY when kernel reports NET_ADDR_PERM (addr_assign_type == 0)
  if [[ -r "/sys/class/net/${iface}/addr_assign_type" && -r "/sys/class/net/${iface}/address" ]]; then
    local assign_type=""
    assign_type="$(tr -d '[:space:]' < "/sys/class/net/${iface}/addr_assign_type" 2>/dev/null || true)"
    if [[ "$assign_type" == "0" ]]; then
      mac="$(tr -d '[:space:]' < "/sys/class/net/${iface}/address" 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
      if is_valid_perm_mac "$mac"; then
        printf '%s' "$mac"
        return 0
      fi
    fi
  fi
  return 1
}

get_iface_usb_id() {
  local cur="$1"
  [[ -n "$cur" && -d "$cur" ]] || return 1
  local depth=0 vid="" pid="" ser="" parent=""
  while [[ "$depth" -lt 8 && "$cur" == /sys/* ]]; do
    if [[ -r "${cur}/idVendor" && -r "${cur}/idProduct" && -r "${cur}/serial" ]]; then
      vid="$(tr -d '[:space:]' < "${cur}/idVendor" 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
      pid="$(tr -d '[:space:]' < "${cur}/idProduct" 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
      ser="$(tr -d '\r\n\t;' < "${cur}/serial" 2>/dev/null | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' || true)"
      if [[ "$vid" =~ ^[0-9a-f]{4}$ && "$pid" =~ ^[0-9a-f]{4}$ && -n "$ser" && ! "$ser" =~ ^0+$ ]]; then
        printf 'usb=%s:%s:%s' "$vid" "$pid" "$ser"
        return 0
      fi
    fi
    parent="${cur%/*}"
    [[ -n "$parent" && "$parent" != "$cur" ]] || break
    cur="$parent"
    depth=$((depth + 1))
  done
  return 1
}

get_iface_identity() {
  local iface="$1"
  local perm="" devpath="" devport="" usbid=""
  perm="$(get_iface_perm_addr "$iface" 2>/dev/null || true)"
  # Require an adapter-specific permanent identifier; a bus/device location + port alone can
  # match a different replacement adapter plugged into the same slot later.
  if [[ -z "$perm" ]]; then
    return 1
  fi
  if [[ -e "/sys/class/net/${iface}/device" ]]; then
    devpath="$(readlink -f "/sys/class/net/${iface}/device" 2>/dev/null || true)"
  fi
  if [[ -r "/sys/class/net/${iface}/dev_port" ]]; then
    devport="$(tr -d '[:space:]' < "/sys/class/net/${iface}/dev_port" 2>/dev/null || true)"
  fi
  usbid="$(get_iface_usb_id "$devpath" 2>/dev/null || true)"
  # Prefer a stable USB vendor:product:serial identifier when available so moving a USB adapter
  # to a different port still resolves uniquely without relying on the volatile sysfs bus path.
  if [[ -n "$usbid" ]]; then
    if [[ -n "$devport" && "$devport" != "0" ]]; then
      printf 'perm=%s;%s;port=%s' "$perm" "$usbid" "$devport"
    else
      printf 'perm=%s;%s' "$perm" "$usbid"
    fi
  elif [[ -n "$devport" && "$devport" != "0" ]]; then
    printf 'perm=%s;dev=%s;port=%s' "$perm" "$devpath" "$devport"
  else
    printf 'perm=%s;dev=%s' "$perm" "$devpath"
  fi
}

list_net_ifaces() {
  local cand_dir cand
  for cand_dir in /sys/class/net/* /sys/class/net/.*; do
    cand="${cand_dir##*/}"
    [[ "$cand" == "." || "$cand" == ".." ]] && continue
    [[ -d "$cand_dir" ]] || continue
    printf '%s\0' "$cand"
  done
}

get_iface_ifindex() {
  local iface="$1"
  [[ -r "/sys/class/net/${iface}/ifindex" ]] || return 1
  local idx=""
  idx="$(tr -d '[:space:]' < "/sys/class/net/${iface}/ifindex" 2>/dev/null || true)"
  [[ "$idx" =~ ^[1-9][0-9]*$ ]] || return 1
  printf '%s' "$idx"
}

get_iface_mtu_by_ifindex() {
  local iface="$1"
  local expected_ifindex="$2"
  [[ "$expected_ifindex" =~ ^[1-9][0-9]*$ ]] || return 1
  (
    cd -P "/sys/class/net/${iface}" 2>/dev/null || exit 1
    local cur_idx="" mtu=""
    cur_idx="$(tr -d '[:space:]' < ./ifindex 2>/dev/null || true)"
    [[ "$cur_idx" == "$expected_ifindex" ]] || exit 1
    mtu="$(tr -d '[:space:]' < ./mtu 2>/dev/null || true)"
    [[ "$mtu" =~ ^[0-9]+$ ]] || exit 1
    printf '%s' "$mtu"
  ) 2>/dev/null
}

set_iface_mtu_by_ifindex() {
  local iface="$1"
  local expected_ifindex="$2"
  local new_mtu="$3"
  [[ "$expected_ifindex" =~ ^[1-9][0-9]*$ && "$new_mtu" =~ ^[0-9]+$ ]] || return 1
  (
    cd -P "/sys/class/net/${iface}" 2>/dev/null || exit 1
    local cur_idx=""
    cur_idx="$(tr -d '[:space:]' < ./ifindex 2>/dev/null || true)"
    [[ "$cur_idx" == "$expected_ifindex" ]] || exit 1
    printf '%s\n' "$new_mtu" > ./mtu
  ) 2>/dev/null
}

nl80211_power_save_by_ifindex() {
  local action="$1"
  local expected_ifindex="$2"
  local desired="${3:-}"
  [[ "$expected_ifindex" =~ ^[1-9][0-9]*$ ]] || return 1
  [[ -n "$PYTHON3_BIN" ]] || return 127
  "$PYTHON3_BIN" -I - "$action" "$expected_ifindex" "$desired" <<'PYEOF'
import os, socket, struct, sys

NETLINK_GENERIC = 16
NLM_F_REQUEST = 1
NLM_F_ACK = 4
NLMSG_ERROR = 2
GENL_ID_CTRL = 16
CTRL_CMD_GETFAMILY = 3
CTRL_ATTR_FAMILY_ID = 1
CTRL_ATTR_FAMILY_NAME = 2
NL80211_CMD_SET_POWER_SAVE = 61
NL80211_CMD_GET_POWER_SAVE = 62
NL80211_ATTR_IFINDEX = 3
NL80211_ATTR_PS_STATE = 93
NL80211_PS_DISABLED = 0
NL80211_PS_ENABLED = 1

def nla(attr_type, payload):
    nla_len = 4 + len(payload)
    pad = (-nla_len) & 3
    return struct.pack("HH", nla_len, attr_type) + payload + (b"\x00" * pad)

def parse_nlas(buf):
    out = {}
    off = 0
    while off + 4 <= len(buf):
        nla_len, nla_type = struct.unpack_from("HH", buf, off)
        if nla_len < 4 or off + nla_len > len(buf):
            break
        out[nla_type & 0x3FFF] = buf[off + 4:off + nla_len]
        off += (nla_len + 3) & ~3
    return out

class KernelNlError(Exception):
    pass

def genl_req(sock, pid, nlmsg_type, flags, cmd, attrs, seq, on_sent=None):
    body = struct.pack("BBH", cmd, 1, 0) + b"".join(attrs)
    hdr = struct.pack("IHHII", 16 + len(body), nlmsg_type, flags, seq, pid)
    sock.send(hdr + body)
    if on_sent is not None:
        on_sent()
    while True:
        data = sock.recv(65536)
        if not data:
            raise RuntimeError("unexpected EOF on netlink reply")
        off = 0
        while off + 16 <= len(data):
            mlen, mtype, _mflags, mseq, mpid = struct.unpack_from("IHHII", data, off)
            if mlen < 16 or off + mlen > len(data):
                raise RuntimeError("truncated netlink reply")
            payload = data[off + 16:off + mlen]
            off += (mlen + 3) & ~3
            if mseq != seq or (pid and mpid not in (0, pid)):
                continue
            if mtype == NLMSG_ERROR:
                err = struct.unpack_from("i", payload, 0)[0]
                if err == 0:
                    return {}
                raise KernelNlError(os.strerror(-err))
            return parse_nlas(payload[4:])

action = sys.argv[1]
ifindex = int(sys.argv[2])
desired = sys.argv[3] if len(sys.argv) > 3 else ""

sent_set = False
def mark_set_sent():
    global sent_set
    sent_set = True

sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC)
sock.settimeout(5.0)
sock.bind((0, 0))
pid = sock.getsockname()[0]
try:
    ctrl_attrs = genl_req(
        sock, pid, GENL_ID_CTRL, NLM_F_REQUEST, CTRL_CMD_GETFAMILY,
        [nla(CTRL_ATTR_FAMILY_NAME, b"nl80211\x00")], 1
    )
    if CTRL_ATTR_FAMILY_ID not in ctrl_attrs:
        sys.exit(2 if action == "set" else 1)
    fam_id = struct.unpack("H", ctrl_attrs[CTRL_ATTR_FAMILY_ID])[0]
    if action == "get":
        res = genl_req(
            sock, pid, fam_id, NLM_F_REQUEST, NL80211_CMD_GET_POWER_SAVE,
            [nla(NL80211_ATTR_IFINDEX, struct.pack("I", ifindex))], 2
        )
        if NL80211_ATTR_PS_STATE not in res:
            sys.exit(1)
        state = struct.unpack("I", res[NL80211_ATTR_PS_STATE])[0]
        if state == NL80211_PS_ENABLED:
            sys.stdout.write("on")
        elif state == NL80211_PS_DISABLED:
            sys.stdout.write("off")
        else:
            sys.exit(1)
    elif action == "set":
        if desired == "on":
            ps_val = NL80211_PS_ENABLED
        elif desired == "off":
            ps_val = NL80211_PS_DISABLED
        else:
            sys.exit(2)
        genl_req(
            sock, pid, fam_id, NLM_F_REQUEST | NLM_F_ACK, NL80211_CMD_SET_POWER_SAVE,
            [
                nla(NL80211_ATTR_IFINDEX, struct.pack("I", ifindex)),
                nla(NL80211_ATTR_PS_STATE, struct.pack("I", ps_val)),
            ],
            2,
            on_sent=mark_set_sent,
        )
    else:
        sys.exit(1)
except KernelNlError:
    sys.exit(2 if action == "set" else 1)
except (OSError, RuntimeError):
    if action == "set":
        sys.exit(3 if sent_set else 2)
    sys.exit(1)
finally:
    sock.close()
PYEOF
}

resolve_iface_with_index() {
  local saved_ident="$2"
  local target_ident=""
  target_ident="$(normalize_iface_identity "$saved_ident" 2>/dev/null || true)"
  [[ -n "$target_ident" ]] || return 1
  local matched=""
  local matched_idx=""
  local match_count=0
  local cand idx_before cand_ident idx_after
  while IFS= read -r -d '' cand; do
    idx_before="$(get_iface_ifindex "$cand" 2>/dev/null || true)"
    [[ -n "$idx_before" ]] || continue
    cand_ident="$(get_iface_identity "$cand" 2>/dev/null || true)"
    idx_after="$(get_iface_ifindex "$cand" 2>/dev/null || true)"
    if [[ -n "$cand_ident" && "$cand_ident" == "$target_ident" && "$idx_before" == "$idx_after" ]]; then
      matched="$cand"
      matched_idx="$idx_before"
      match_count=$((match_count + 1))
    fi
  done < <(list_net_ifaces)
  if [[ "$match_count" -eq 1 && -n "$matched" && -n "$matched_idx" ]]; then
    printf '%s\t%s' "$matched_idx" "$matched"
    return 0
  fi
  return 1
}

resolve_iface_by_identity() {
  local resolved=""
  resolved="$(resolve_iface_with_index "$1" "$2" 2>/dev/null || true)"
  [[ -n "$resolved" ]] || return 1
  printf '%s' "${resolved#*$'\t'}"
}

record_baseline_entry() {
  local kind="$1"
  local key="$2"
  local val="$3"
  local ident="${4:-}"
  ensure_state_dir
  if ! has_baseline_entry "$kind" "$key" "$ident"; then
    local tmp_file
    tmp_file="$(mktemp "${STATE_DIR}/.tune-state.XXXXXX")"
    chmod 600 "$tmp_file"
    if [[ -f "$STATE_FILE" ]]; then
      if ! cat "$STATE_FILE" > "$tmp_file"; then
        rm -f "$tmp_file"
        return 1
      fi
    fi
    if [[ -n "$ident" ]]; then
      if ! printf '%s\t%s\t%s\t%s\n' "$kind" "$key" "$val" "$ident" >> "$tmp_file"; then
        rm -f "$tmp_file"
        return 1
      fi
    else
      if ! printf '%s\t%s\t%s\n' "$kind" "$key" "$val" >> "$tmp_file"; then
        rm -f "$tmp_file"
        return 1
      fi
    fi
    mv -f "$tmp_file" "$STATE_FILE"
    chmod 600 "$STATE_FILE"
  elif [[ -f "$STATE_FILE" ]]; then
    chmod 600 "$STATE_FILE"
  fi
}

detect_nm_state() {
  if command -v nmcli >/dev/null 2>&1; then
    local nm_run="" nm_rc=0
    nm_run="$(nmcli -t -f RUNNING general 2>/dev/null | head -n 1)" || nm_rc=$?
    if [[ "$nm_run" == "running" ]]; then
      printf 'running'
      return 0
    fi
    if [[ "$nm_run" == "not running" || "$nm_rc" -eq 8 ]]; then
      printf 'stopped'
      return 0
    fi
  fi
  if command -v systemctl >/dev/null 2>&1; then
    local sc_state=""
    sc_state="$(systemctl is-active NetworkManager 2>/dev/null || true)"
    case "$sc_state" in
      active|reloading)
        printf 'running'
        return 0
        ;;
      inactive|failed|dead|deactivating)
        printf 'stopped'
        return 0
        ;;
    esac
  fi
  if command -v pgrep >/dev/null 2>&1; then
    local pg_rc=0
    pgrep -x NetworkManager >/dev/null 2>&1 || pg_rc=$?
    if [[ "$pg_rc" -eq 0 ]]; then
      printf 'running'
      return 0
    elif [[ "$pg_rc" -eq 1 && -d /proc ]]; then
      printf 'stopped'
      return 0
    fi
  elif command -v pidof >/dev/null 2>&1; then
    local po_rc=0
    pidof NetworkManager >/dev/null 2>&1 || po_rc=$?
    if [[ "$po_rc" -eq 0 ]]; then
      printf 'running'
      return 0
    elif [[ "$po_rc" -eq 1 && -d /proc ]]; then
      printf 'stopped'
      return 0
    fi
  fi
  printf 'unknown'
}

reload_nm_conf() {
  if command -v nmcli >/dev/null 2>&1; then
    if nmcli general reload conf >/dev/null 2>&1; then
      return 0
    fi
  fi
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet NetworkManager 2>/dev/null; then
    if systemctl reload NetworkManager >/dev/null 2>&1; then
      return 0
    fi
  fi
  return 1
}

remove_baseline_entry() {
  local kind="$1"
  local key="$2"
  local ident="${3:-}"
  [[ -f "$STATE_FILE" ]] || return 0
  local tmp_file
  tmp_file="$(mktemp "${STATE_DIR}/.tune-state.XXXXXX")"
  chmod 600 "$tmp_file"
  if [[ -n "$ident" ]]; then
    local norm_ident=""
    norm_ident="$(normalize_iface_identity "$ident" 2>/dev/null || printf '%s' "$ident")"
    MATCH_KIND="$kind" MATCH_KEY="$key" MATCH_ID="$norm_ident" awk -F '\t' '
      BEGIN {
        k = ENVIRON["MATCH_KIND"]
        n = ENVIRON["MATCH_KEY"]
        id = ENVIRON["MATCH_ID"]
      }
      {
        fid = $4
        sub(/^ifindex=[^;]*;/, "", fid)
        sub(/^addr=/, "perm=", fid)
        if ($1 == k && ((fid != "" && fid == id) || (fid == "" && $2 == n))) next
        print
      }
    ' "$STATE_FILE" > "$tmp_file"
  else
    MATCH_KIND="$kind" MATCH_KEY="$key" awk -F '\t' '
      BEGIN { k = ENVIRON["MATCH_KIND"]; n = ENVIRON["MATCH_KEY"] }
      !($1 == k && $2 == n)
    ' "$STATE_FILE" > "$tmp_file"
  fi
  if [[ -s "$tmp_file" ]]; then
    mv -f "$tmp_file" "$STATE_FILE"
    chmod 600 "$STATE_FILE"
  else
    rm -f "$tmp_file" "$STATE_FILE"
  fi
}

is_revert_entry_completed() {
  local line="$1"
  [[ -f "$REVERT_DONE_FILE" ]] || return 1
  grep -Fqx -- "$line" "$REVERT_DONE_FILE" 2>/dev/null
}

record_revert_done_entry() {
  local line="$1"
  ensure_state_dir
  verify_safe_state_file_path "$REVERT_DONE_FILE"
  if is_revert_entry_completed "$line"; then
    return 0
  fi
  local old_umask
  old_umask="$(umask)"
  umask 077
  if ! printf '%s\n' "$line" >> "$REVERT_DONE_FILE"; then
    umask "$old_umask"
    return 1
  fi
  umask "$old_umask"
  return 0
}

record_revert_inprogress_entry() {
  local line="$1"
  ensure_state_dir
  verify_safe_state_file_path "$REVERT_INPROG_FILE"
  local tmp_inprog=""
  if ! tmp_inprog="$(mktemp "${STATE_DIR}/.revert-inprog.XXXXXX" 2>/dev/null)"; then
    return 1
  fi
  if ! chmod 600 "$tmp_inprog" \
    || ! printf '%s\n' "$line" > "$tmp_inprog" \
    || ! mv -f "$tmp_inprog" "$REVERT_INPROG_FILE" \
    || ! chmod 600 "$REVERT_INPROG_FILE"; then
    rm -f "$tmp_inprog" 2>/dev/null || true
    return 1
  fi
  return 0
}

clear_revert_inprogress_entry() {
  if [[ -e "$REVERT_INPROG_FILE" || -L "$REVERT_INPROG_FILE" ]]; then
    verify_safe_state_file_path "$REVERT_INPROG_FILE"
    rm -f "$REVERT_INPROG_FILE" || return 1
  fi
  return 0
}

check_unresolved_inprogress_revert() {
  [[ -e "$REVERT_INPROG_FILE" || -L "$REVERT_INPROG_FILE" ]] || return 0
  verify_safe_state_file_path "$REVERT_INPROG_FILE"
  if [[ ! -r "$REVERT_INPROG_FILE" ]]; then
    echo "Error: in-progress revert marker $REVERT_INPROG_FILE is unreadable; keeping marker." >&2
    return 1
  fi
  if [[ ! -s "$REVERT_INPROG_FILE" ]]; then
    rm -f "$REVERT_INPROG_FILE" || return 1
    return 0
  fi
  local pending_line=""
  if ! pending_line="$(head -n 1 "$REVERT_INPROG_FILE")"; then
    echo "Error: failed reading in-progress revert marker $REVERT_INPROG_FILE; keeping marker." >&2
    return 1
  fi
  if [[ -z "$pending_line" ]]; then
    rm -f "$REVERT_INPROG_FILE" || return 1
    return 0
  fi
  # If STATE_FILE is genuinely absent (not unreadable/non-regular) or grep confirms no matching baseline line (rc == 1),
  # clear the stale in-progress marker safely; fail closed on any read error (rc >= 2).
  if [[ ! -e "$STATE_FILE" && ! -L "$STATE_FILE" ]]; then
    rm -f "$REVERT_INPROG_FILE" || return 1
    return 0
  fi
  verify_safe_state_file_path "$STATE_FILE"
  if [[ ! -r "$STATE_FILE" ]]; then
    echo "Error: baseline state file $STATE_FILE is unreadable while checking $REVERT_INPROG_FILE; keeping marker." >&2
    return 1
  fi
  local grep_rc=0
  grep -Fqx -- "$pending_line" "$STATE_FILE" || grep_rc=$?
  if [[ "$grep_rc" -eq 1 ]]; then
    rm -f "$REVERT_INPROG_FILE" || return 1
    return 0
  elif [[ "$grep_rc" -ne 0 ]]; then
    echo "Error: failed reading $STATE_FILE while checking $REVERT_INPROG_FILE (grep exit $grep_rc); keeping marker." >&2
    return 1
  fi
  echo "Error: previous --revert started restoring '${pending_line}' (recorded in $REVERT_INPROG_FILE) but did not record completion." >&2
  echo "       Refusing to replay this restore blindly because the runtime write may have already succeeded (and a later manual setting could be overwritten)." >&2
  echo "       Verify the current live setting, remove that line from $STATE_FILE if already restored, remove $REVERT_INPROG_FILE, and retry." >&2
  return 1
}

reconcile_completed_revert_entries() {
  [[ -e "$REVERT_DONE_FILE" || -L "$REVERT_DONE_FILE" ]] || return 0
  verify_safe_state_file_path "$REVERT_DONE_FILE"
  if [[ ! -f "$STATE_FILE" ]]; then
    if ! rm -f "$REVERT_DONE_FILE"; then
      return 1
    fi
    return 0
  fi
  # An empty completion journal has zero recorded completions and must NEVER discard STATE_FILE.
  if [[ ! -s "$REVERT_DONE_FILE" ]]; then
    if ! rm -f "$REVERT_DONE_FILE"; then
      return 1
    fi
    return 0
  fi
  local tmp_file
  if ! tmp_file="$(mktemp "${STATE_DIR}/.tune-state.XXXXXX" 2>/dev/null)"; then
    return 1
  fi
  if ! chmod 600 "$tmp_file"; then
    rm -f "$tmp_file" 2>/dev/null || true
    return 1
  fi
  if ! DONE_PATH="$REVERT_DONE_FILE" awk '
    FILENAME == ENVIRON["DONE_PATH"] { done[$0] = 1; next }
    !($0 in done) { print }
  ' "$REVERT_DONE_FILE" "$STATE_FILE" > "$tmp_file"; then
    rm -f "$tmp_file" 2>/dev/null || true
    return 1
  fi
  if [[ -s "$tmp_file" ]]; then
    if ! mv -f "$tmp_file" "$STATE_FILE"; then
      rm -f "$tmp_file" 2>/dev/null || true
      return 1
    fi
    if ! chmod 600 "$STATE_FILE"; then
      return 1
    fi
  else
    if ! rm -f "$STATE_FILE"; then
      rm -f "$tmp_file" 2>/dev/null || true
      return 1
    fi
    rm -f "$tmp_file" 2>/dev/null || true
  fi
  if ! rm -f "$REVERT_DONE_FILE"; then
    return 1
  fi
  return 0
}

write_dropin_atomic() {
  local target="$1"
  shift
  local dir="${target%/*}"
  local base="${target##*/}"
  mkdir -p "$dir"
  if [[ -L "$target" || ( -e "$target" && ! -f "$target" ) ]]; then
    echo "Error: refusing to write drop-in to symlink or non-regular path $target" >&2
    return 1
  fi
  local tmp_file=""
  if ! tmp_file="$(mktemp "${dir}/.${base}.tmp.XXXXXX")"; then
    echo "Error: failed creating temporary drop-in in $dir for $target" >&2
    return 1
  fi
  if ! printf '%s\n' "$@" > "$tmp_file" || ! chmod 0644 "$tmp_file"; then
    rm -f "$tmp_file"
    echo "Error: failed preparing temporary drop-in for $target" >&2
    return 1
  fi
  if [[ -L "$target" || ( -e "$target" && ! -f "$target" ) ]]; then
    rm -f "$tmp_file"
    echo "Error: refusing to overwrite symlink or non-regular path $target" >&2
    return 1
  fi
  if ! mv -f "$tmp_file" "$target"; then
    rm -f "$tmp_file"
    echo "Error: failed atomically publishing $target" >&2
    return 1
  fi
  return 0
}

is_legacy_global_nm_conf() {
  local f="$1"
  [[ -f "$f" && ! -L "$f" ]] || return 1
  awk '
    {
      sub(/#.*/, "")
      gsub(/^[[:space:]]+|[[:space:]]+$/, "")
      if ($0 == "") next
      if ($0 == "[connection]") { seen_sec++; next }
      if ($0 ~ /^wifi\.powersave[[:space:]]*=[[:space:]]*2$/) { seen_ps++; next }
      bad = 1
    }
    END { exit((!bad && seen_sec == 1 && seen_ps == 1) ? 0 : 1) }
  ' "$f"
}

is_script_owned_nm_dropin() {
  local f="$1"
  [[ -f "$f" && ! -L "$f" ]] || return 1
  awk '
    {
      sub(/#.*/, "")
      gsub(/^[[:space:]]+|[[:space:]]+$/, "")
      if ($0 == "") next
      if ($0 ~ /^\[connection-crushgrid-wifi-[0-9a-fA-F]+\]$/ && length($0) == 40) {
        seen_sec++
        sec_is_mac = 1
        sec_slug = tolower(substr($0, 28, 12))
        next
      }
      if ($0 ~ /^\[connection(-crushgrid-wifi-[a-zA-Z0-9._-]+)?\]$/) {
        seen_sec++
        sec_is_if = 1
        next
      }
      if ($0 ~ /^match-device=mac:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]$/) {
        seen_mac_match++
        mac_slug = tolower(substr($0, 18))
        gsub(/:/, "", mac_slug)
        next
      }
      if ($0 ~ /^match-device=interface-name:[a-zA-Z0-9._-]+$/) {
        seen_if_match++
        next
      }
      if ($0 ~ /^wifi\.powersave[[:space:]]*=[[:space:]]*2$/) { seen_ps++; next }
      bad = 1
    }
    END {
      ok_mac = (!bad && seen_sec == 1 && sec_is_mac && seen_mac_match == 1 && seen_if_match == 0 && mac_slug == sec_slug && seen_ps == 1)
      ok_if = (!bad && seen_sec == 1 && (sec_is_if || sec_is_mac) && seen_mac_match == 0 && seen_if_match == 1 && seen_ps == 1)
      exit((ok_mac || ok_if) ? 0 : 1)
    }
  ' "$f"
}

is_script_owned_iface_nm_dropin() {
  local f="$1"
  local expected_if="$2"
  is_script_owned_nm_dropin "$f" || return 1
  TARGET_IF="$expected_if" awk '
    BEGIN { target = "match-device=interface-name:" ENVIRON["TARGET_IF"] }
    {
      sub(/#.*/, "")
      gsub(/^[[:space:]]+|[[:space:]]+$/, "")
      if ($0 == target) found++
    }
    END { exit(found == 1 ? 0 : 1) }
  ' "$f"
}

if [[ "${CRUSHGRID_TUNE_LIB_ONLY:-0}" == "1" ]]; then
  # shellcheck disable=SC2317
  return 0 2>/dev/null || exit 0
fi

acquire_tune_lock

if [[ "$REVERT" -eq 1 ]]; then
  # Reconcile any completed restores persisted during an earlier failed retry-state write
  # before reading baselines so already-restored entries (e.g. MTU) are never replayed.
  if ! reconcile_completed_revert_entries; then
    echo "Error: failed reconciling completed revert entries in $REVERT_DONE_FILE; resolve state directory error before retrying --revert." >&2
    exit 1
  fi
  if ! check_unresolved_inprogress_revert; then
    exit 1
  fi
  HAD_BASELINE_FILE=0
  if [[ -f "$STATE_FILE" ]]; then
    HAD_BASELINE_FILE=1
  fi
  REMOVED_SYSCTL_DROPIN=0
  if [[ -e "$SYSCTL_CONF" ]]; then
    REMOVED_SYSCTL_DROPIN=1
  fi
  REMOVED_NM_LEGACY_CONF=0
  REMOVED_NM_DROPIN=0
  if [[ -e "$NM_LEGACY_CONF" || -L "$NM_LEGACY_CONF" ]]; then
    if is_legacy_global_nm_conf "$NM_LEGACY_CONF"; then
      REMOVED_NM_LEGACY_CONF=1
      REMOVED_NM_DROPIN=1
    else
      echo "Preserving custom NetworkManager file $NM_LEGACY_CONF (not created by tune-linux.sh)." >&2
    fi
  fi
  NM_DROPINS_TO_REMOVE=()
  for nm_dropin in "${NM_CONF_PREFIX}"-*.conf; do
    if [[ -e "$nm_dropin" || -L "$nm_dropin" ]]; then
      if is_script_owned_nm_dropin "$nm_dropin"; then
        NM_DROPINS_TO_REMOVE+=("$nm_dropin")
        REMOVED_NM_DROPIN=1
      else
        echo "Preserving custom NetworkManager file $nm_dropin (not created by tune-linux.sh)." >&2
      fi
    fi
  done
  LEGACY_SYSCTL_FULLY_COVERED=0
  if [[ "$REMOVED_SYSCTL_DROPIN" -eq 1 && ! -L "$SYSCTL_CONF" && -f "$SYSCTL_CONF" && -r "$SYSCTL_CONF" && -f "$STATE_FILE" ]]; then
    LEGACY_SYSCTL_KEY_COUNT=0
    LEGACY_SYSCTL_MISSING=0
    while IFS= read -r raw_line || [[ -n "$raw_line" ]]; do
      trimmed_line="${raw_line%%#*}"
      trimmed_line="${trimmed_line#"${trimmed_line%%[![:space:]]*}"}"
      trimmed_line="${trimmed_line%"${trimmed_line##*[![:space:]]}"}"
      [[ -z "$trimmed_line" ]] && continue
      if [[ "$trimmed_line" != *"="* ]]; then
        LEGACY_SYSCTL_MISSING=1
        break
      fi
      legacy_key="${trimmed_line%%=*}"
      legacy_key="${legacy_key%"${legacy_key##*[![:space:]]}"}"
      legacy_key="${legacy_key#"${legacy_key%%[![:space:]]*}"}"
      if [[ -z "$legacy_key" ]]; then
        LEGACY_SYSCTL_MISSING=1
        break
      fi
      LEGACY_SYSCTL_KEY_COUNT=$((LEGACY_SYSCTL_KEY_COUNT + 1))
      if ! has_baseline_entry "sysctl" "$legacy_key"; then
        LEGACY_SYSCTL_MISSING=1
        break
      fi
    done < "$SYSCTL_CONF"
    if [[ "$LEGACY_SYSCTL_KEY_COUNT" -gt 0 && "$LEGACY_SYSCTL_MISSING" -eq 0 ]]; then
      LEGACY_SYSCTL_FULLY_COVERED=1
    fi
  fi
  # Record pending reload operations BEFORE removing drop-ins so failed reloads remain retryable
  # without replaying already-restored runtime baselines on subsequent --revert runs.
  if [[ "$REMOVED_SYSCTL_DROPIN" -eq 1 && "$LEGACY_SYSCTL_FULLY_COVERED" -eq 0 ]]; then
    record_baseline_entry "pending_op" "legacy_sysctl_reload" "1"
  fi
  if [[ "$REMOVED_NM_DROPIN" -eq 1 ]]; then
    record_baseline_entry "pending_op" "nm_reload" "1"
  fi
  rm -f "$SYSCTL_CONF" "$MODULES_CONF"
  if [[ "$REMOVED_NM_LEGACY_CONF" -eq 1 ]]; then
    rm -f "$NM_LEGACY_CONF"
  fi
  for nm_dropin in "${NM_DROPINS_TO_REMOVE[@]}"; do
    rm -f "$nm_dropin"
  done
  PENDING_LEGACY_SYSCTL_LINE="pending_op"$'\t'"legacy_sysctl_reload"$'\t'"1"
  PENDING_NM_RELOAD_LINE="pending_op"$'\t'"nm_reload"$'\t'"1"
  NEED_LEGACY_SYSCTL_RELOAD=0
  if has_baseline_entry "pending_op" "legacy_sysctl_reload" && ! is_revert_entry_completed "$PENDING_LEGACY_SYSCTL_LINE"; then
    NEED_LEGACY_SYSCTL_RELOAD=1
  fi
  NEED_NM_RELOAD=0
  if has_baseline_entry "pending_op" "nm_reload" && ! is_revert_entry_completed "$PENDING_NM_RELOAD_LINE"; then
    NEED_NM_RELOAD=1
  fi
  REVERT_FAILED=0
  COMPLETION_WRITE_FAILED=0
  DID_LEGACY_SYSCTL_CLEANUP=0
  RETAINED_ENTRIES=()
  # Only fall back to `sysctl --system` for legacy cleanup when a sysctl drop-in was removed
  # without a saved runtime sysctl baseline (or retrying a previously failed legacy reload).
  # Persist successful reload completion BEFORE restoring dependent sysctl baselines so a partial
  # revert retry never replays `sysctl --system` over already-restored baselines.
  LEGACY_SYSCTL_RELOAD_FAILED=0
  if [[ "$NEED_LEGACY_SYSCTL_RELOAD" -eq 1 ]]; then
    if ! "$SYSCTL_BIN" --system >/dev/null 2>&1; then
      echo "Error: failed to reload system sysctl configuration after removing $SYSCTL_CONF; deferring saved sysctl restore and keeping pending reload for retry." >&2
      REVERT_FAILED=1
      LEGACY_SYSCTL_RELOAD_FAILED=1
      RETAINED_ENTRIES+=("$PENDING_LEGACY_SYSCTL_LINE")
    elif ! record_revert_done_entry "$PENDING_LEGACY_SYSCTL_LINE"; then
      echo "Error: reloaded system sysctl configuration but failed recording completion in $REVERT_DONE_FILE; deferring dependent sysctl restores." >&2
      REVERT_FAILED=1
      LEGACY_SYSCTL_RELOAD_FAILED=1
      COMPLETION_WRITE_FAILED=1
      RETAINED_ENTRIES+=("$PENDING_LEGACY_SYSCTL_LINE")
    else
      DID_LEGACY_SYSCTL_CLEANUP=1
    fi
  fi
  # Process any pending NetworkManager reload BEFORE restoring saved Wi-Fi power_save baselines,
  # persisting completion before dependent Wi-Fi restores so retries never replay a completed reload.
  NM_RELOAD_FAILED=0
  if [[ "$NEED_NM_RELOAD" -eq 1 ]]; then
    nm_state="$(detect_nm_state)"
    if [[ "$nm_state" == "running" ]]; then
      if ! reload_nm_conf; then
        echo "Error: failed to reload active NetworkManager daemon; deferring Wi-Fi baseline restore and keeping pending reload for retry." >&2
        REVERT_FAILED=1
        NM_RELOAD_FAILED=1
        RETAINED_ENTRIES+=("$PENDING_NM_RELOAD_LINE")
      elif ! record_revert_done_entry "$PENDING_NM_RELOAD_LINE"; then
        echo "Error: reloaded NetworkManager daemon but failed recording completion in $REVERT_DONE_FILE; deferring dependent Wi-Fi restores." >&2
        REVERT_FAILED=1
        NM_RELOAD_FAILED=1
        COMPLETION_WRITE_FAILED=1
        RETAINED_ENTRIES+=("$PENDING_NM_RELOAD_LINE")
      fi
    elif [[ "$nm_state" == "unknown" ]]; then
      echo "Error: could not determine NetworkManager daemon state to reload removed drop-ins; deferring Wi-Fi baseline restore and keeping pending reload for retry." >&2
      REVERT_FAILED=1
      NM_RELOAD_FAILED=1
      RETAINED_ENTRIES+=("$PENDING_NM_RELOAD_LINE")
    else
      if ! record_revert_done_entry "$PENDING_NM_RELOAD_LINE"; then
        echo "Error: NetworkManager is not running but failed recording completion of pending nm_reload in $REVERT_DONE_FILE; deferring dependent Wi-Fi restores." >&2
        REVERT_FAILED=1
        NM_RELOAD_FAILED=1
        COMPLETION_WRITE_FAILED=1
        RETAINED_ENTRIES+=("$PENDING_NM_RELOAD_LINE")
      fi
    fi
  fi
  if [[ -f "$STATE_FILE" && "$COMPLETION_WRITE_FAILED" -eq 0 ]]; then
    while IFS=$'\t' read -r kind key val ident _; do
      [[ -z "$kind" && -z "$key" && -z "$val" ]] && continue
      orig_line="$kind"$'\t'"$key"$'\t'"$val"
      if [[ -n "${ident:-}" ]]; then
        orig_line="${orig_line}"$'\t'"$ident"
      fi
      if is_revert_entry_completed "$orig_line"; then
        continue
      fi
      case "$kind" in
        pending_op)
          # Handled explicitly via NEED_LEGACY_SYSCTL_RELOAD / NEED_NM_RELOAD.
          ;;
        sysctl)
          if [[ "$LEGACY_SYSCTL_RELOAD_FAILED" -eq 1 ]]; then
            RETAINED_ENTRIES+=("$orig_line")
          elif [[ "$key" =~ ^net\.(core|ipv4)\.[a-z0-9_]+$ && -n "$val" ]]; then
            if ! record_revert_inprogress_entry "$orig_line"; then
              echo "Error: failed recording in-progress restore state in $REVERT_INPROG_FILE before restoring sysctl $key=$val; halting further restores." >&2
              REVERT_FAILED=1
              COMPLETION_WRITE_FAILED=1
              break
            elif ! "$SYSCTL_BIN" -w "${key}=${val}" >/dev/null 2>&1; then
              if ! clear_revert_inprogress_entry; then
                echo "Error: could not restore sysctl $key=$val and failed clearing $REVERT_INPROG_FILE." >&2
                REVERT_FAILED=1
                COMPLETION_WRITE_FAILED=1
                break
              fi
              echo "Error: could not restore sysctl $key=$val" >&2
              REVERT_FAILED=1
              RETAINED_ENTRIES+=("$orig_line")
            elif ! record_revert_done_entry "$orig_line"; then
              echo "Error: restored sysctl $key=$val but failed recording completion in $REVERT_DONE_FILE; retained $REVERT_INPROG_FILE and halted further restores to prevent replay on retry." >&2
              REVERT_FAILED=1
              COMPLETION_WRITE_FAILED=1
              break
            elif ! clear_revert_inprogress_entry; then
              echo "Error: recorded sysctl $key=$val completion but failed clearing $REVERT_INPROG_FILE; halting further restores." >&2
              REVERT_FAILED=1
              COMPLETION_WRITE_FAILED=1
              break
            fi
          else
            echo "Error: invalid saved sysctl baseline entry '$key'" >&2
            REVERT_FAILED=1
            RETAINED_ENTRIES+=("$orig_line")
          fi
          ;;
        mtu)
          if [[ "$key" =~ ^[a-zA-Z0-9._-]+$ && "$val" =~ ^[0-9]+$ ]]; then
            target_pair=""
            target_ifindex=""
            target_if=""
            if [[ -z "${ident:-}" ]]; then
              echo "Error: saved MTU baseline for '$key' lacks adapter identity; refusing name-only restore and keeping baseline." >&2
              REVERT_FAILED=1
              RETAINED_ENTRIES+=("$orig_line")
            elif ! target_pair="$(resolve_iface_with_index "$key" "$ident")"; then
              echo "Error: could not identify original adapter for '$key' ($ident); refusing to modify unrelated interface and keeping baseline." >&2
              REVERT_FAILED=1
              RETAINED_ENTRIES+=("$orig_line")
            else
              target_ifindex="${target_pair%%$'\t'*}"
              target_if="${target_pair#*$'\t'}"
              if ! record_revert_inprogress_entry "$orig_line"; then
                echo "Error: failed recording in-progress restore state in $REVERT_INPROG_FILE before restoring MTU $val on $target_if; halting further restores." >&2
                REVERT_FAILED=1
                COMPLETION_WRITE_FAILED=1
                break
              elif ! set_iface_mtu_by_ifindex "$target_if" "$target_ifindex" "$val"; then
                if ! clear_revert_inprogress_entry; then
                  echo "Error: could not restore MTU $val on $target_if (ifindex=$target_ifindex) and failed clearing $REVERT_INPROG_FILE." >&2
                  REVERT_FAILED=1
                  COMPLETION_WRITE_FAILED=1
                  break
                fi
                echo "Error: could not restore MTU $val on $target_if (ifindex=$target_ifindex); keeping baseline." >&2
                REVERT_FAILED=1
                RETAINED_ENTRIES+=("$orig_line")
              elif ! record_revert_done_entry "$orig_line"; then
                echo "Error: restored MTU $val on $target_if but failed recording completion in $REVERT_DONE_FILE; retained $REVERT_INPROG_FILE and halted further restores to prevent replay on retry." >&2
                REVERT_FAILED=1
                COMPLETION_WRITE_FAILED=1
                break
              elif ! clear_revert_inprogress_entry; then
                echo "Error: recorded MTU $val completion on $target_if but failed clearing $REVERT_INPROG_FILE; halting further restores." >&2
                REVERT_FAILED=1
                COMPLETION_WRITE_FAILED=1
                break
              fi
            fi
          else
            echo "Error: invalid saved MTU baseline entry '$key'" >&2
            REVERT_FAILED=1
            RETAINED_ENTRIES+=("$orig_line")
          fi
          ;;
        wifi_ps)
          if [[ "$NM_RELOAD_FAILED" -eq 1 ]]; then
            RETAINED_ENTRIES+=("$orig_line")
          elif [[ "$key" =~ ^[a-zA-Z0-9._-]+$ && ( "$val" == "on" || "$val" == "off" ) ]]; then
            target_pair=""
            target_ifindex=""
            target_if=""
            if [[ -z "${ident:-}" ]]; then
              echo "Error: saved Wi-Fi baseline for '$key' lacks adapter identity; refusing name-only restore and keeping baseline." >&2
              REVERT_FAILED=1
              RETAINED_ENTRIES+=("$orig_line")
            elif ! target_pair="$(resolve_iface_with_index "$key" "$ident")"; then
              echo "Error: could not identify original Wi-Fi adapter for '$key' ($ident); refusing to modify unrelated interface and keeping baseline." >&2
              REVERT_FAILED=1
              RETAINED_ENTRIES+=("$orig_line")
            elif [[ -z "$PYTHON3_BIN" ]]; then
              echo "Error: python3 not found; cannot bind Wi-Fi power_save restore to resolved ifindex for $key (keeping baseline)." >&2
              REVERT_FAILED=1
              RETAINED_ENTRIES+=("$orig_line")
            else
              target_ifindex="${target_pair%%$'\t'*}"
              target_if="${target_pair#*$'\t'}"
              if ! record_revert_inprogress_entry "$orig_line"; then
                echo "Error: failed recording in-progress restore state in $REVERT_INPROG_FILE before restoring power_save $val on $target_if; halting further restores." >&2
                REVERT_FAILED=1
                COMPLETION_WRITE_FAILED=1
                break
              else
                ps_rc=0
                nl80211_power_save_by_ifindex set "$target_ifindex" "$val" 2>/dev/null || ps_rc=$?
                if [[ "$ps_rc" -ne 0 ]]; then
                  if [[ "$ps_rc" -eq 2 ]]; then
                    if ! clear_revert_inprogress_entry; then
                      echo "Error: could not restore power_save $val on $target_if (ifindex=$target_ifindex) and failed clearing $REVERT_INPROG_FILE." >&2
                      REVERT_FAILED=1
                      COMPLETION_WRITE_FAILED=1
                      break
                    fi
                    echo "Error: could not restore power_save $val on $target_if (ifindex=$target_ifindex); keeping baseline." >&2
                    REVERT_FAILED=1
                    RETAINED_ENTRIES+=("$orig_line")
                  else
                    echo "Error: restoring power_save $val on $target_if (ifindex=$target_ifindex) had an unknown outcome (missing netlink ACK, exit=$ps_rc); keeping $REVERT_INPROG_FILE so reconciliation/operator check protects manual changes." >&2
                    REVERT_FAILED=1
                    COMPLETION_WRITE_FAILED=1
                    break
                  fi
                elif ! record_revert_done_entry "$orig_line"; then
                  echo "Error: restored power_save $val on $target_if but failed recording completion in $REVERT_DONE_FILE; retained $REVERT_INPROG_FILE and halted further restores to prevent replay on retry." >&2
                  REVERT_FAILED=1
                  COMPLETION_WRITE_FAILED=1
                  break
                elif ! clear_revert_inprogress_entry; then
                  echo "Error: recorded power_save $val completion on $target_if but failed clearing $REVERT_INPROG_FILE; halting further restores." >&2
                  REVERT_FAILED=1
                  COMPLETION_WRITE_FAILED=1
                  break
                fi
              fi
            fi
          else
            echo "Error: invalid saved Wi-Fi power_save baseline entry '$key'" >&2
            REVERT_FAILED=1
            RETAINED_ENTRIES+=("$orig_line")
          fi
          ;;
        *)
          echo "Error: unknown baseline entry kind '$kind' in $STATE_FILE" >&2
          REVERT_FAILED=1
          RETAINED_ENTRIES+=("$orig_line")
          ;;
      esac
    done < "$STATE_FILE"
  fi
  if [[ "$REVERT_FAILED" -eq 0 ]]; then
    if ! rm -f "$STATE_FILE"; then
      echo "Error: restored runtime settings but failed removing $STATE_FILE; kept $REVERT_DONE_FILE for reconciliation." >&2
      exit 1
    fi
    if ! rm -f "$REVERT_DONE_FILE" "$REVERT_INPROG_FILE"; then
      echo "Error: restored runtime settings but failed removing revert tracking files in $STATE_DIR." >&2
      exit 1
    fi
    if [[ "$DID_LEGACY_SYSCTL_CLEANUP" -eq 1 ]]; then
      echo "Removed persisted squiz-archive tuning files and reloaded system sysctl configuration."
      echo "Note: sysctl --system does not reset live kernel values for keys not set by another drop-in (such as net.ipv4.tcp_notsent_lowat); reboot or explicitly reset any uncovered live sysctl settings before applying tuning again."
    elif [[ "$HAD_BASELINE_FILE" -eq 1 ]]; then
      echo "Removed persisted squiz-archive tuning files and restored saved runtime baseline."
    else
      echo "Removed persisted squiz-archive tuning files (no saved runtime baseline found; reboot or reset uncovered sysctls before reapplying)."
    fi
  elif [[ "$COMPLETION_WRITE_FAILED" -eq 1 ]]; then
    echo "Error: could not persist revert progress/completion tracking; preserved $STATE_FILE, $REVERT_DONE_FILE, and $REVERT_INPROG_FILE for verification before retry." >&2
  elif [[ "${#RETAINED_ENTRIES[@]}" -gt 0 ]]; then
    ensure_state_dir
    tmp_state=""
    if tmp_state="$(mktemp "${STATE_DIR}/.tune-state.XXXXXX" 2>/dev/null)" \
      && chmod 600 "$tmp_state" \
      && printf '%s\n' "${RETAINED_ENTRIES[@]}" > "$tmp_state" \
      && mv -f "$tmp_state" "$STATE_FILE" \
      && chmod 600 "$STATE_FILE"; then
      rm -f "$REVERT_DONE_FILE" "$REVERT_INPROG_FILE" || true
      echo "Error: one or more revert steps could not complete; kept only unresolved entries/pending reloads in $STATE_FILE for retry." >&2
    else
      [[ -n "$tmp_state" ]] && rm -f "$tmp_state"
      echo "Error: failed writing updated retry state to $STATE_FILE; completed restores remain recorded in $REVERT_DONE_FILE so retry will reconcile them without replay." >&2
    fi
  else
    rm -f "$STATE_FILE" "$REVERT_DONE_FILE" "$REVERT_INPROG_FILE" || true
    echo "Error: revert did not fully complete." >&2
  fi
  if [[ "$REVERT_FAILED" -ne 0 ]]; then
    exit 1
  fi
  exit 0
fi

if [[ -e "$REVERT_DONE_FILE" || -L "$REVERT_DONE_FILE" ]]; then
  if ! reconcile_completed_revert_entries; then
    echo "Error: failed reconciling completed revert entries in $REVERT_DONE_FILE before apply; free space or run --revert first." >&2
    exit 1
  fi
fi
if ! check_unresolved_inprogress_revert; then
  exit 1
fi
if has_baseline_entry "pending_op" "legacy_sysctl_reload"; then
  echo "Error: a previous --revert has an unfinished legacy_sysctl_reload in $STATE_FILE." >&2
  echo "       Finish running: sudo $0 --revert   (and reboot or reset uncovered live sysctl settings) before applying tuning." >&2
  exit 1
fi

# Reject symlinks (including dangling symlinks) and non-regular paths BEFORE reading or redirecting SYSCTL_CONF,
# and detect any legacy sysctl drop-in lacking saved pre-tune baselines BEFORE capturing current kernel sysctls.
if [[ -L "$SYSCTL_CONF" ]]; then
  echo "Error: sysctl drop-in path $SYSCTL_CONF is a symlink (including dangling symlinks); run --revert or remove the symlink before applying tuning." >&2
  exit 1
fi
if [[ -e "$SYSCTL_CONF" ]]; then
  if [[ ! -f "$SYSCTL_CONF" || ! -r "$SYSCTL_CONF" ]]; then
    echo "Error: existing sysctl drop-in $SYSCTL_CONF is unreadable or not a regular file; run --revert (or inspect/remove $SYSCTL_CONF) before applying tuning." >&2
    exit 1
  fi
  legacy_sysctl_uncovered=0
  legacy_sysctl_keys=0
  while IFS= read -r raw_line || [[ -n "$raw_line" ]]; do
    trimmed_line="${raw_line%%#*}"
    trimmed_line="${trimmed_line#"${trimmed_line%%[![:space:]]*}"}"
    trimmed_line="${trimmed_line%"${trimmed_line##*[![:space:]]}"}"
    [[ -z "$trimmed_line" ]] && continue
    if [[ "$trimmed_line" != *"="* ]]; then
      legacy_sysctl_uncovered=1
      break
    fi
    existing_sysctl_key="${trimmed_line%%=*}"
    existing_sysctl_key="${existing_sysctl_key%"${existing_sysctl_key##*[![:space:]]}"}"
    existing_sysctl_key="${existing_sysctl_key#"${existing_sysctl_key%%[![:space:]]*}"}"
    if [[ -z "$existing_sysctl_key" ]] || ! has_baseline_entry "sysctl" "$existing_sysctl_key"; then
      legacy_sysctl_uncovered=1
      break
    fi
    legacy_sysctl_keys=$((legacy_sysctl_keys + 1))
  done < "$SYSCTL_CONF"
  if [[ "$legacy_sysctl_uncovered" -eq 1 || "$legacy_sysctl_keys" -eq 0 ]]; then
    echo "Error: detected existing legacy sysctl drop-in $SYSCTL_CONF without saved pre-tune baselines in $STATE_FILE." >&2
    echo "       Run: sudo $0 --revert   to remove $SYSCTL_CONF, then reboot (or explicitly reset any live sysctl settings not covered by another drop-in, such as net.ipv4.tcp_notsent_lowat) before applying again; sysctl --system alone can leave uncovered live values unchanged." >&2
    exit 1
  fi
fi

MOD_BBR_OK=0
MOD_FQ_OK=0
if [[ -n "$MODPROBE_BIN" ]]; then
  "$MODPROBE_BIN" tcp_bbr 2>/dev/null || echo "Warning: could not load tcp_bbr module" >&2
  "$MODPROBE_BIN" sch_fq 2>/dev/null || echo "Warning: could not load sch_fq module" >&2
fi

SETTINGS=(
  "net.core.default_qdisc=fq"
  "net.ipv4.tcp_congestion_control=bbr"
  "net.core.rmem_max=16777216"
  "net.core.wmem_max=16777216"
  "net.ipv4.tcp_rmem=4096 262144 16777216"
  "net.ipv4.tcp_wmem=4096 262144 16777216"
  "net.ipv4.tcp_slow_start_after_idle=0"
  "net.ipv4.tcp_mtu_probing=1"
  "net.ipv4.tcp_notsent_lowat=131072"
)

APPLIED_SETTINGS=()
APPLY_FAILED=0
for kv in "${SETTINGS[@]}"; do
  k="${kv%%=*}"
  had_baseline=0
  if has_baseline_entry "sysctl" "$k"; then
    had_baseline=1
  fi
  orig_val=""
  if [[ "$had_baseline" -eq 0 ]]; then
    orig_val="$("$SYSCTL_BIN" -n "$k" 2>/dev/null | tr '\t' ' ' | tr -s ' ' || true)"
    if [[ -z "$orig_val" ]]; then
      echo "Error: failed to read baseline for sysctl $k; skipping write" >&2
      APPLY_FAILED=1
      continue
    fi
    record_baseline_entry "sysctl" "$k" "$orig_val"
  fi
  if "$SYSCTL_BIN" -w "$kv" >/dev/null 2>&1; then
    APPLIED_SETTINGS+=("$kv")
    case "$kv" in
      "net.core.default_qdisc=fq") MOD_FQ_OK=1 ;;
      "net.ipv4.tcp_congestion_control=bbr") MOD_BBR_OK=1 ;;
    esac
  else
    echo "Error: failed to set $kv" >&2
    APPLY_FAILED=1
    if [[ "$had_baseline" -eq 0 ]]; then
      cur_val="$("$SYSCTL_BIN" -n "$k" 2>/dev/null | tr '\t' ' ' | tr -s ' ' || true)"
      if [[ "$cur_val" == "$orig_val" ]]; then
        remove_baseline_entry "sysctl" "$k"
      fi
    fi
  fi
done

if [[ "$PERSIST" -eq 1 ]]; then
  if [[ "$APPLY_FAILED" -eq 1 ]]; then
    echo "Warning: skipping persistence of rejected sysctl settings." >&2
  fi
  if [[ "${#APPLIED_SETTINGS[@]}" -gt 0 ]]; then
    if [[ -L "$SYSCTL_CONF" || ( -e "$SYSCTL_CONF" && ! -f "$SYSCTL_CONF" ) ]]; then
      echo "Error: refusing to write sysctl drop-in to symlink or non-regular path $SYSCTL_CONF" >&2
      exit 1
    fi
    write_dropin_atomic "$SYSCTL_CONF" "${APPLIED_SETTINGS[@]}" || exit 1
    echo "Persisted applied sysctl settings to $SYSCTL_CONF"
  elif [[ -e "$SYSCTL_CONF" || -L "$SYSCTL_CONF" ]]; then
    rm -f "$SYSCTL_CONF"
    echo "Removed stale sysctl drop-in $SYSCTL_CONF (no sysctl settings qualified for persistence)"
  fi
  MODULES_TO_PERSIST=()
  if [[ "$MOD_BBR_OK" -eq 1 ]]; then
    MODULES_TO_PERSIST+=("tcp_bbr")
  fi
  if [[ "$MOD_FQ_OK" -eq 1 ]]; then
    MODULES_TO_PERSIST+=("sch_fq")
  fi
  if [[ "${#MODULES_TO_PERSIST[@]}" -gt 0 ]]; then
    if [[ -L "$MODULES_CONF" || ( -e "$MODULES_CONF" && ! -f "$MODULES_CONF" ) ]]; then
      echo "Error: refusing to write modules drop-in to symlink or non-regular path $MODULES_CONF" >&2
      exit 1
    fi
    write_dropin_atomic "$MODULES_CONF" "${MODULES_TO_PERSIST[@]}" || exit 1
    echo "Persisted modules to $MODULES_CONF"
  elif [[ -e "$MODULES_CONF" || -L "$MODULES_CONF" ]]; then
    rm -f "$MODULES_CONF"
    echo "Removed stale modules drop-in $MODULES_CONF (no modules qualified for persistence)"
  fi
fi

if [[ -n "$JUMBO_IF" ]]; then
  if [[ ! -d "/sys/class/net/${JUMBO_IF}" ]]; then
    echo "Error: interface '$JUMBO_IF' does not exist" >&2
    APPLY_FAILED=1
  else
    mtu_idx_before="$(get_iface_ifindex "$JUMBO_IF" 2>/dev/null || true)"
    mtu_ident="$(get_iface_identity "$JUMBO_IF" 2>/dev/null || true)"
    mtu_idx_after="$(get_iface_ifindex "$JUMBO_IF" 2>/dev/null || true)"
    mtu_pair=""
    mtu_ifindex=""
    mtu_resolved=""
    if [[ -n "$mtu_ident" && -n "$mtu_idx_before" && "$mtu_idx_before" == "$mtu_idx_after" ]]; then
      mtu_pair="$(resolve_iface_with_index "$JUMBO_IF" "$mtu_ident" 2>/dev/null || true)"
      if [[ -n "$mtu_pair" ]]; then
        mtu_ifindex="${mtu_pair%%$'\t'*}"
        mtu_resolved="${mtu_pair#*$'\t'}"
      fi
    fi
    had_mtu_baseline=0
    if [[ -n "$mtu_ident" && "$mtu_resolved" == "$JUMBO_IF" && "$mtu_ifindex" == "$mtu_idx_before" ]] && has_baseline_entry "mtu" "$JUMBO_IF" "$mtu_ident"; then
      had_mtu_baseline=1
    fi
    orig_mtu=""
    mtu_ready=1
    if [[ -z "$mtu_ident" || "$mtu_resolved" != "$JUMBO_IF" || -z "$mtu_ifindex" || "$mtu_ifindex" != "$mtu_idx_before" ]]; then
      echo "Error: adapter identity for '$JUMBO_IF' is unavailable or not unique among interfaces; skipping MTU change" >&2
      APPLY_FAILED=1
      mtu_ready=0
    elif [[ "$had_mtu_baseline" -eq 0 ]]; then
      orig_mtu="$(get_iface_mtu_by_ifindex "$JUMBO_IF" "$mtu_ifindex" 2>/dev/null || true)"
      if [[ ! "$orig_mtu" =~ ^[0-9]+$ ]]; then
        echo "Error: failed to read baseline MTU on '$JUMBO_IF' (ifindex=$mtu_ifindex); skipping MTU change" >&2
        APPLY_FAILED=1
        mtu_ready=0
      else
        record_baseline_entry "mtu" "$JUMBO_IF" "$orig_mtu" "$mtu_ident"
      fi
    fi
    if [[ "$mtu_ready" -eq 1 ]]; then
      if set_iface_mtu_by_ifindex "$JUMBO_IF" "$mtu_ifindex" 9000; then
        echo "Set runtime MTU 9000 on $JUMBO_IF (requires end-to-end MTU 9000 on switch and peers)."
      else
        echo "Error: failed to set MTU 9000 on '$JUMBO_IF' (ifindex=$mtu_ifindex)" >&2
        APPLY_FAILED=1
        if [[ "$had_mtu_baseline" -eq 0 ]]; then
          cur_mtu="$(get_iface_mtu_by_ifindex "$JUMBO_IF" "$mtu_ifindex" 2>/dev/null || true)"
          if [[ "$cur_mtu" == "$orig_mtu" ]]; then
            remove_baseline_entry "mtu" "$JUMBO_IF" "$mtu_ident"
          fi
        fi
      fi
    fi
  fi
fi

if [[ -n "$WIFI_IF" ]]; then
  wifi_idx_before="$(get_iface_ifindex "$WIFI_IF" 2>/dev/null || true)"
  wifi_ident="$(get_iface_identity "$WIFI_IF" 2>/dev/null || true)"
  wifi_idx_after="$(get_iface_ifindex "$WIFI_IF" 2>/dev/null || true)"
  wifi_pair=""
  wifi_ifindex=""
  wifi_resolved=""
  if [[ -n "$wifi_ident" && -n "$wifi_idx_before" && "$wifi_idx_before" == "$wifi_idx_after" ]]; then
    wifi_pair="$(resolve_iface_with_index "$WIFI_IF" "$wifi_ident" 2>/dev/null || true)"
    if [[ -n "$wifi_pair" ]]; then
      wifi_ifindex="${wifi_pair%%$'\t'*}"
      wifi_resolved="${wifi_pair#*$'\t'}"
    fi
  fi
  had_wifi_baseline=0
  if [[ -n "$wifi_ident" && "$wifi_resolved" == "$WIFI_IF" && "$wifi_ifindex" == "$wifi_idx_before" ]] && has_baseline_entry "wifi_ps" "$WIFI_IF" "$wifi_ident"; then
    had_wifi_baseline=1
  fi
  orig_ps=""
  wifi_ready=1
  if [[ -z "$PYTHON3_BIN" ]]; then
    echo "Error: python3 not found; cannot bind Wi-Fi power_save mutation to resolved ifindex on '$WIFI_IF'" >&2
    APPLY_FAILED=1
    wifi_ready=0
  elif [[ -z "$wifi_ident" || "$wifi_resolved" != "$WIFI_IF" || -z "$wifi_ifindex" || "$wifi_ifindex" != "$wifi_idx_before" ]]; then
    echo "Error: could not determine a unique interface-specific identity for '$WIFI_IF'; skipping power_save change" >&2
    APPLY_FAILED=1
    wifi_ready=0
  elif [[ "$had_wifi_baseline" -eq 0 ]]; then
    orig_ps="$(nl80211_power_save_by_ifindex get "$wifi_ifindex" 2>/dev/null || true)"
    if [[ "$orig_ps" != "on" && "$orig_ps" != "off" ]]; then
      echo "Error: failed to read baseline Wi-Fi power_save on '$WIFI_IF' (ifindex=$wifi_ifindex); skipping power_save change" >&2
      APPLY_FAILED=1
      wifi_ready=0
    else
      record_baseline_entry "wifi_ps" "$WIFI_IF" "$orig_ps" "$wifi_ident"
    fi
  fi
  wifi_applied=0
  if [[ "$wifi_ready" -eq 1 ]]; then
    if nl80211_power_save_by_ifindex set "$wifi_ifindex" off 2>/dev/null; then
      echo "Disabled Wi-Fi power_save on $WIFI_IF"
      wifi_applied=1
    else
      echo "Error: could not disable power_save on '$WIFI_IF' (ifindex=$wifi_ifindex; unsupported driver or transient error)" >&2
      APPLY_FAILED=1
      if [[ "$had_wifi_baseline" -eq 0 ]]; then
        cur_ps="$(nl80211_power_save_by_ifindex get "$wifi_ifindex" 2>/dev/null || true)"
        if [[ "$cur_ps" == "$orig_ps" ]]; then
          remove_baseline_entry "wifi_ps" "$WIFI_IF" "$wifi_ident"
        fi
      fi
    fi
  fi
  if [[ "$PERSIST" -eq 1 && "$wifi_applied" -eq 1 ]]; then
    nm_available=0
    if [[ -n "$(find_bin NetworkManager)" || -n "$(find_bin nmcli)" ]]; then
      nm_available=1
    fi
    wifi_perm_mac=""
    cur_wifi_idx="$(get_iface_ifindex "$WIFI_IF" 2>/dev/null || true)"
    if [[ "$cur_wifi_idx" == "$wifi_ifindex" ]]; then
      wifi_perm_mac="$(get_iface_perm_addr "$WIFI_IF" 2>/dev/null || true)"
      if [[ "$(get_iface_ifindex "$WIFI_IF" 2>/dev/null || true)" != "$wifi_ifindex" ]]; then
        wifi_perm_mac=""
      fi
    fi
    wifi_perm_mac_unique=0
    if [[ -n "$wifi_perm_mac" ]] && is_valid_perm_mac "$wifi_perm_mac"; then
      mac_matches=0
      while IFS= read -r -d '' cand_if; do
        cand_mac="$(get_iface_perm_addr "$cand_if" 2>/dev/null || true)"
        if [[ -n "$cand_mac" && "$cand_mac" == "$wifi_perm_mac" ]]; then
          mac_matches=$((mac_matches + 1))
        fi
      done < <(list_net_ifaces)
      if [[ "$mac_matches" -eq 1 ]]; then
        wifi_perm_mac_unique=1
      fi
    fi
    if [[ "$nm_available" -eq 1 && "$wifi_perm_mac_unique" -eq 1 ]]; then
      wifi_mac_slug="${wifi_perm_mac//:/}"
      NM_IF_CONF="${NM_MAC_CONF_PREFIX}-${wifi_mac_slug}.conf"
      mkdir -p "${NM_IF_CONF%/*}"
      if [[ -L "$NM_IF_CONF" || ( -e "$NM_IF_CONF" && ! -f "$NM_IF_CONF" ) ]]; then
        echo "Error: refusing to write NetworkManager drop-in to symlink or non-regular path $NM_IF_CONF" >&2
        exit 1
      fi
      # Validate any existing legacy global drop-in BEFORE mutating files so custom operator configs
      # are never removed, and publish the MAC-scoped replacement BEFORE deleting legacy drop-ins
      # and reloading NetworkManager.
      nm_legacy_blocked=0
      nm_retire_legacy_global=0
      if [[ -e "$NM_LEGACY_CONF" || -L "$NM_LEGACY_CONF" ]]; then
        if is_legacy_global_nm_conf "$NM_LEGACY_CONF"; then
          nm_retire_legacy_global=1
        else
          echo "Error: existing $NM_LEGACY_CONF does not match the legacy script-owned drop-in; inspect or remove $NM_LEGACY_CONF manually before enabling MAC-scoped Wi-Fi persistence (--revert preserves custom files)." >&2
          APPLY_FAILED=1
          nm_legacy_blocked=1
        fi
      fi
      if [[ "$nm_legacy_blocked" -eq 0 ]]; then
      write_dropin_atomic "$NM_IF_CONF" \
        "[connection-crushgrid-wifi-${wifi_mac_slug}]" \
        "match-device=mac:${wifi_perm_mac}" \
        "wifi.powersave = 2" || exit 1
      if [[ "$nm_retire_legacy_global" -eq 1 ]]; then
        record_baseline_entry "pending_op" "nm_reload" "1"
        rm -f "$NM_LEGACY_CONF"
        echo "Retired legacy global NetworkManager Wi-Fi drop-in $NM_LEGACY_CONF in favor of MAC-scoped $NM_IF_CONF."
      fi
      # Remove any older interface-name-scoped drop-in ONLY after publishing $NM_IF_CONF and
      # verifying BOTH full script-owned structure (preserving operator-customized files) AND exact
      # interface selector match (so a MAC-like interface name never removes another adapter's drop-in).
      legacy_if_conf="${NM_CONF_PREFIX}-${WIFI_IF}.conf"
      if [[ ( -e "$legacy_if_conf" || -L "$legacy_if_conf" ) && "$legacy_if_conf" != "$NM_IF_CONF" ]]; then
        if is_script_owned_iface_nm_dropin "$legacy_if_conf" "$WIFI_IF"; then
          record_baseline_entry "pending_op" "nm_reload" "1"
          rm -f "$legacy_if_conf"
        else
          echo "Preserving custom NetworkManager file $legacy_if_conf (not created by tune-linux.sh)." >&2
        fi
      fi
      nm_state="$(detect_nm_state)"
      if [[ "$nm_state" == "running" ]]; then
        if reload_nm_conf; then
          remove_baseline_entry "pending_op" "nm_reload"
        else
          echo "Error: wrote $NM_IF_CONF but failed to reload active NetworkManager daemon; leaving drop-in in place for retry." >&2
          APPLY_FAILED=1
        fi
      elif [[ "$nm_state" == "unknown" ]]; then
        echo "Error: wrote $NM_IF_CONF but could not determine NetworkManager daemon state to reload it." >&2
        APPLY_FAILED=1
      fi
      override_found=0
      if command -v nmcli >/dev/null 2>&1; then
        while IFS=: read -r uuid _ cdev; do
          if [[ -n "$uuid" && "$cdev" == "$WIFI_IF" ]]; then
            ps_val="$(nmcli -g 802-11-wireless.powersave connection show uuid "$uuid" 2>/dev/null || true)"
            if [[ -n "$ps_val" && "$ps_val" != "0" && "$ps_val" != "2" && "$ps_val" != "default" && "$ps_val" != "disable" && "$ps_val" != "--" ]]; then
              conn_name="$(nmcli -g connection.id connection show uuid "$uuid" 2>/dev/null || printf '%s' "$uuid")"
              echo "Warning: NetworkManager profile '$conn_name' ($uuid) has 802-11-wireless.powersave=$ps_val which overrides $NM_IF_CONF across reconnects." >&2
              echo "         Run: nmcli connection modify uuid \"$uuid\" 802-11-wireless.powersave 0" >&2
              override_found=1
            fi
          fi
        done < <(nmcli -t -f UUID,TYPE,DEVICE connection show --active 2>/dev/null || true)
      fi
      if [[ "$override_found" -eq 0 ]]; then
        echo "Persisted NetworkManager config to $NM_IF_CONF (bound to permanent MAC $wifi_perm_mac where profiles leave powersave=0)"
      fi
      fi
    elif [[ "$nm_available" -eq 1 ]]; then
      echo "Error: changed runtime Wi-Fi power_save on '$WIFI_IF' only; adapter lacks a unique persistent permanent MAC so --persist NetworkManager drop-in was not written." >&2
      APPLY_FAILED=1
    else
      echo "Error: changed runtime Wi-Fi power_save on '$WIFI_IF' only; NetworkManager persistence backend is unavailable so --persist was not applied." >&2
      APPLY_FAILED=1
    fi
  fi
fi

echo "Current Linux TCP settings:"
show_status
if [[ "$APPLY_FAILED" -ne 0 ]]; then
  echo "Error: one or more requested tuning settings failed to apply." >&2
  exit 1
fi
