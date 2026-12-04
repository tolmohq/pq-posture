#!/usr/bin/env bash
# Light post-quantum probe: 3 connections per target, no scanning, no load.
#
# Usage: pq-probe.sh target ...
#   target = host[:port[:mode]]  or  [ipv6]:port[:mode]
#   mode   = tls (default, port 443) | smtp (STARTTLS, port 25) | ssh (port 22)
#   e.g.   pq-probe.sh app.example.com api.example.com:8443 mx.example.com:25:smtp git.example.com:22:ssh
#
# Output: a header with the vantage point, then one pipe-separated line per target:
#   target | mode | pq_only | negotiated | tls12 | cert_key | cert_issuer | error
#   pq_only    tls/smtp: yes = the server completes a TLS 1.3 handshake when the client offers
#              ONLY X25519MLKEM768 (hybrid ML-KEM). This is the scorecard metric.
#              ssh: yes = the server accepts a PQ-hybrid KEX (mlkem768x25519-sha256 or
#              sntrup761x25519-sha512) offered alone.
#   negotiated group (tls) / KEX (ssh) chosen when a modern client offers PQ + classical.
#   tls12      yes = the server still accepts TLS 1.2; clients limited to TLS 1.2 get
#              classical key exchange there (no PQ in TLS 1.2). "-" for ssh.
#   cert_key   leaf certificate key (tls/smtp) or host key type (ssh). Only ONE certificate is
#              seen: a server with dual RSA/ECDSA certs shows the one picked for our offer.
#   Handshakes per TLS target: pq-only, mixed (yields the cert), TLS 1.2 (yields the cert when
#   the server has no TLS 1.3).
#
# Run from a network without TLS inspection (corporate proxies/middleboxes re-terminate TLS and
# change the result). Outbound port 25 is blocked on many home, office and cloud networks.
set -u

OPENSSL="${OPENSSL:-}"
if [ -z "$OPENSSL" ]; then
  for c in openssl /opt/homebrew/opt/openssl@3/bin/openssl /opt/homebrew/bin/openssl /usr/local/opt/openssl@3/bin/openssl /usr/local/bin/openssl; do
    if command -v "$c" >/dev/null 2>&1 && "$c" list -kem-algorithms 2>/dev/null | grep -qi mlkem; then OPENSSL=$(command -v "$c"); break; fi
  done
fi
if [ -z "$OPENSSL" ]; then
  cat >&2 <<'EOF'
error: need OpenSSL >= 3.5 with ML-KEM, or set OPENSSL=/path/to/openssl.
  macOS:  brew install openssl@3
  Linux:  Debian 13, Ubuntu 25.10+, current Amazon Linux 2023 ship 3.5 (Ubuntu 24.04/25.04 do not);
          or run in a container: docker run --rm -v "$PWD":/w -w /w debian:trixie \
            sh -c 'apt-get -qq update && apt-get -qq install -y openssl openssh-client >/dev/null && bash scripts/pq-probe.sh HOST'
EOF
  exit 2
fi
TO="$(command -v timeout || command -v gtimeout || true)"
[ -z "$TO" ] && echo "warning: no 'timeout'/'gtimeout' (GNU coreutils); a silent host can hang the probe" >&2

echo "# vantage: $(uname -n) $(uname -s) | $("$OPENSSL" version | cut -d' ' -f1-2) | $(date -u +%Y-%m-%dT%H:%MZ)"
echo "# target | mode | pq_only | negotiated | tls12 | cert_key | cert_issuer | error"

is_ip() { case "$1" in *:*|*[0-9].[0-9]*[0-9]) [ -z "$(printf %s "$1" | tr -d '0-9a-fA-F.:')" ];; *) return 1;; esac; }

hs() { # host port mode extra-args...
  local host=$1 port=$2 mode=$3; shift 3
  local addr=$host sni=()
  case "$host" in *:*) addr="[$host]";; esac
  is_ip "$host" || sni=(-servername "$host")
  local st=(); [ "$mode" = smtp ] && st=(-starttls smtp)
  ${TO:+$TO 15} "$OPENSSL" s_client -connect "$addr:$port" ${sni[@]+"${sni[@]}"} ${st[@]+"${st[@]}"} "$@" </dev/null 2>&1
}
group() { # PQ group name, or classical:<group>
  sed -n 's/^Negotiated TLS1.3 group: //p; s/^Peer Temp Key: \([^,]*\).*/\1/p' | head -1 |
    sed '/[Mm][Ll][Kk][Ee][Mm]/!s/^./classical:&/'
}
established() { grep -qE '^(CONNECTION ESTABLISHED|New, TLSv1\.[23])' && echo yes || echo no; }

sshkex() { # host port kex-list -> "chosen-kex hostkey=<type>" (ignores ~/.ssh/config)
  local host=$1 port=$2 k=$3 opt
  opt=(-o "KexAlgorithms=$k")
  ${TO:+$TO 15} ssh -F /dev/null -v -p "$port" -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=none "${opt[@]}" "probe@$host" true 2>&1 |
    sed -n 's/^debug1: kex: algorithm: //p; s/^debug1: kex: host key algorithm: /hostkey=/p' | tr '\n' ' '
}

for target in "$@"; do
  mode=tls
  if [ "${target#\[}" != "$target" ]; then          # [ipv6]:port[:mode]
    host=${target#\[}; host=${host%%]*}; rest=${target#*]}; rest=${rest#:}
    port=${rest%%:*}; [ "$rest" != "${rest#*:}" ] && mode=${rest#*:}
  else
    IFS=: read -r host port m <<<"$target"; [ -n "${m:-}" ] && mode=$m
  fi
  case "$mode" in tls) d=443;; smtp) d=25;; ssh) d=22;; *) echo "$target | $mode | - | - | - | - | - | unknown mode"; continue;; esac
  port=${port:-$d}

  if [ "$mode" = ssh ]; then
    command -v ssh >/dev/null || { echo "$host:$port | ssh | - | - | - | - | - | no ssh client"; continue; }
    have=$(ssh -Q kex 2>/dev/null | tr '\n' ' ')
    pql=""; for k in mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com; do
      case " $have " in *" $k "*) pql="${pql:+$pql,}$k";; esac; done
    case "$pql" in mlkem*) ;; *) echo "warning: local OpenSSH < 9.9 cannot offer mlkem768x25519-sha256 (only: ${pql:-no PQ KEX})" >&2;; esac
    pqk=""; [ -n "$pql" ] && pqk=$(sshkex "$host" "$port" "$pql")
    dflt=$(sshkex "$host" "$port" "${pql:+$pql,}curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256")
    neg=$(printf '%s' "$dflt" | awk '{print $1}')
    hk=$(printf '%s' "$dflt" | sed -n 's/.*hostkey=\([^ ]*\).*/\1/p')
    case "$pqk" in mlkem*|sntrup*) pq=yes;; *) pq=no;; esac
    err=""; [ -z "$dflt" ] && err="no SSH handshake (closed, filtered or timeout)"
    echo "$host:$port | ssh | $pq | ${neg:--} | - | ${hk:--} | - | $err"
    continue
  fi

  pq=$(hs "$host" "$port" "$mode" -tls1_3 -groups X25519MLKEM768 | established)
  mixed=$(hs "$host" "$port" "$mode" -tls1_3 -groups X25519MLKEM768:X25519:P-256 -showcerts)
  legacy=$(hs "$host" "$port" "$mode" -tls1_2 -showcerts)
  t12=$(printf '%s\n' "$legacy" | established)

  # A TLS 1.2-only server fails the TLS 1.3 attempt: take its group and
  # certificate from the TLS 1.2 handshake instead.
  hello=$mixed
  printf '%s\n' "$mixed" | grep -q -- '-----BEGIN CERTIFICATE-----' || hello=$legacy
  neg=$(printf '%s\n' "$hello" | group)
  cert=$(printf '%s\n' "$hello" | awk '/-----BEGIN CERTIFICATE-----/{f=1} f{print} /-----END CERTIFICATE-----/{exit}')
  key="-"; iss="-"
  if [ -n "$cert" ]; then
    txt=$(printf '%s\n' "$cert" | "$OPENSSL" x509 -noout -text 2>/dev/null)
    alg=$(printf '%s\n' "$txt" | sed -n 's/^ *Public Key Algorithm: //p' | head -1)
    bits=$(printf '%s\n' "$txt" | sed -n 's/^ *[A-Za-z-]*Public-Key: (\([0-9]*\) bit.*/\1/p' | head -1)
    curve=$(printf '%s\n' "$txt" | sed -n 's/^ *NIST CURVE: //p' | head -1)
    case "$alg" in rsaEncryption) key="RSA-$bits";; id-ecPublicKey) key="EC-${curve:-$bits}";; *) key="$alg";; esac
    iss=$(printf '%s\n' "$cert" | "$OPENSSL" x509 -noout -issuer -nameopt oneline 2>/dev/null | sed 's/^issuer=//')
  fi
  # Match OpenSSL's own error lines only (":error:", "SSL alert number", a
  # non-zero "errno=": s_client ends a clean session with errno=0), never free
  # text: a certificate name such as alerts.example.com must not read as an
  # error, while a server that sends its certificate and then rejects us
  # (e.g. it requires a client certificate) must still show why.
  err=$(printf '%s\n' "$hello" | grep -E ':error:|SSL alert number|errno=[1-9]|BIO_lookup|timed out|didn.t find starttls' | head -1 | cut -c1-80)
  [ -z "$cert" ] && [ -z "$err" ] && err="no handshake (closed, filtered or timeout)"

  echo "$host:$port | $mode | $pq | ${neg:--} | $t12 | ${key:--} | ${iss:--} | ${err}"
done
