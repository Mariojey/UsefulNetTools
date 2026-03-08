#!/bin/bash

LOG="/var/log/auth.log"

echo "===== SECURITY LOG ANALYZER ====="
echo "1. Logs from time span"
echo "2. Failed logins"
echo "3. Passed logins"
echo "4. Sudo permission usage"
echo "5. Bruteforce IP ranking"
echo "6. Users ranking"
echo "7. ALERT: IP > 5 failed logins"
echo "Or use one of this command: "
echo "filterBy <Sentence> e. g gnome-keyring-deamon"
echo "0. Exit"

echo "Choose option: "
read -r option parameters

case $option in

1)
    read -p "Type day (e. g. 2026-01-12): " day
    grep "$day" $LOG
    ;;

2)
    echo "=== FAILED LOGINS ==="
    grep "Failed password" $LOG
    ;;

3)
    echo "=== SUCCESSFUL LOGINS ==="
    grep "Accepted password" $LOG
    ;;

4)
    echo "=== SUDO USAGE ==="
    grep "sudo:" $LOG
    ;;

5)
    echo "=== BRUTE FORCE IP RANKING ==="
    grep "Failed password" $LOG | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr
    ;;

6)
    echo "=== USER LOGIN RANKING ==="
    grep "Accepted password" $LOG | awk '{print $9}' | sort | uniq -c | sort -nr
    ;;

7)
    echo "=== ALERT: IP WITH >5 FAILURES ==="
    grep "Failed password" $LOG | awk '{print $(NF-3)}' | sort | uniq -c | awk '$1 > 5 {print "ALERT:", $2, "->", $1, "attempts"}'
    ;;

0)
    echo "Bye bye"
    exit 0
    ;;

"filterBy")
    echo "=== WORD $parameters IN AUTH.LOG ==="
    grep "$parameters" $LOG 
    ;;

*)
    echo "Unknown command"
    echo $option
    echo $parameters
    ;;

esac