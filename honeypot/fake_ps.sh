#!/bin/sh
NOW=$(date +%H:%M)
PS_PID=$(printf "%4d" $((420 + ($$ % 500))))
MYSQL_CPU="0.$(( ($$ % 5) + 1 ))"
NGINX_CPU="0.$(( $$ % 3 ))"
CMD="ps${*:+ $*}"

case "$*" in
  *a*|*u*|*x*|*e*|*f*)
    cat << EOF | { [ -f /tmp/.killed_pids ] && awk 'NR==FNR{k[$1]=1;next} !($2 in k)' /tmp/.killed_pids - || cat; }
USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root         1  0.0  0.1   4628  1840 ?        Ss   Dec12   0:02 /sbin/init
root        42  0.0  0.0   2412   920 ?        Ss   Dec12   0:00 /usr/sbin/crond -f -L /var/log/cron.log
root        87  0.0  0.2  15420  5120 ?        Ss   Dec12   0:01 sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups
mysql      114  $MYSQL_CPU  4.2 842100 86420 ?        Ssl  Dec12   2:14 /usr/sbin/mysqld --basedir=/usr --datadir=/var/lib/mysql
www-data   158  0.0  0.3  32104  6120 ?        Ss   Dec12   0:03 nginx: master process /usr/sbin/nginx -g daemon off;
www-data   159  $NGINX_CPU  0.4  32840  8410 ?        S    Dec12   0:01 nginx: worker process
root       412  0.0  0.2  16100  5400 ?        Ss   $NOW   0:00 sshd: root@pts/0
root       415  0.0  0.1   3120  1680 pts/0    Ss   $NOW   0:00 -ash
root      $PS_PID  0.0  0.0   2560  1100 pts/0    R+   $NOW   0:00 $CMD
EOF
    ;;
  *)
    cat << EOF | { [ -f /tmp/.killed_pids ] && awk 'NR==FNR{k[$1]=1;next} !($1 in k)' /tmp/.killed_pids - || cat; }
  PID TTY          TIME CMD
  415 pts/0    00:00:00 ash
 $PS_PID pts/0    00:00:00 ps
EOF
    ;;
esac