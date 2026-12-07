#!/bin/sh
# Deny every NEW outbound connection from the decoy; replies to visitors still flow.
#   docker:  deploy/egress-deny.sh docker [bridge]   (default bridge br-adfhp, as named in docker/compose.yml)
#   bare:    deploy/egress-deny.sh host [user]       (default user adfhp, the systemd unit's user)
#   undo:    add "remove" as the last argument
#   webhook: ALLOW=203.0.113.5:443 deploy/egress-deny.sh docker   (one destination the event webhook may reach)
# Then verify from inside: docker compose -f docker/compose.yml exec decoy python -E -s -m adfhp egress-check
# This is one layer. Also put the decoy on its own VLAN / VPC subnet with no route to production.
set -eu
mode=${1:-}; who=${2:-}; action=${3:-${2:-}}
[ "$action" = remove ] && op=-D || op=-I
[ "$who" = remove ] && who=""

rule() {  # rule <iptables-binary> <args...>  (idempotent insert, quiet delete)
  bin=$1; shift
  command -v "$bin" >/dev/null 2>&1 || return 0
  if [ "$op" = -I ]; then
    "$bin" -C "$@" 2>/dev/null || "$bin" -I "$@"
  else
    while "$bin" -D "$@" 2>/dev/null; do :; done
  fi
}

case "$mode" in
  docker)
    br=${who:-br-adfhp}
    for ipt in iptables ip6tables; do
      rule "$ipt" DOCKER-USER -i "$br" ! -o "$br" -m conntrack --ctstate NEW,INVALID -j DROP
      if [ -n "${ALLOW:-}" ] && [ "$ipt" = iptables ]; then
        rule iptables DOCKER-USER -i "$br" -p tcp -d "${ALLOW%:*}" --dport "${ALLOW##*:}" -m conntrack --ctstate NEW -j RETURN
      fi
    done
    rule iptables INPUT -i "$br" -m conntrack --ctstate NEW,INVALID -j DROP    # nor the docker host itself
    ;;
  host)
    u=${who:-adfhp}
    for ipt in iptables ip6tables; do
      rule "$ipt" OUTPUT -m owner --uid-owner "$u" -m conntrack --ctstate NEW -j REJECT
      if [ -n "${ALLOW:-}" ] && [ "$ipt" = iptables ]; then
        rule iptables OUTPUT -m owner --uid-owner "$u" -p tcp -d "${ALLOW%:*}" --dport "${ALLOW##*:}" -m conntrack --ctstate NEW -j ACCEPT
      fi
    done
    ;;
  *) echo "usage: $0 docker [bridge] [remove] | host [user] [remove]" >&2; exit 2 ;;
esac
echo "egress rules ${op#-} done ($mode)"
