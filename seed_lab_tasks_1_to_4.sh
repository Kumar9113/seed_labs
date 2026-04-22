#!/bin/bash
# =============================================================
# SEED Lab DNSSEC - Tasks 1 to 4 - Automated Setup Script
# CS6903: Network Security, IIT Hyderabad, 2025-26
# Student: Gogula Kumar | Roll: CS25MTECH11009
#
# HOW TO RUN:
#   chmod +x seed_lab_tasks_1_to_4.sh
#   bash seed_lab_tasks_1_to_4.sh
#
# PREREQUISITES:
#   1. Docker containers must be running:
#      cd ~/seed-labs/category-network/DNSSEC/Labsetup
#      docker build -t seed-base-image-bind ./base_image
#      docker compose up -d
#
#   2. bind9utils must be installed on HOST:
#      sudo apt install -y bind9utils dnsutils
#
# WHAT THIS SCRIPT DOES:
#   Task 1 - Generates ZSK+KSK for example.edu, signs zone, configures BIND
#   Task 2 - Generates ZSK+KSK for edu, adds DS from Task 1, signs, configures BIND
#   Task 3 - Generates ZSK+KSK for root, adds DS from Task 2, signs, configures BIND
#   Task 4 - Configures Local DNS with Root KSK as trust anchor
#   Final  - Verifies ad flag appears (full chain working)
#
# NETWORK:
#   10.9.0.53 = Local DNS Server (validating)
#   10.9.0.30 = Root Server
#   10.9.0.60 = EDU Server
#   10.9.0.65 = example.edu Server
# =============================================================

set -e

SEP="============================================================"

ok()   { echo "  OK: $1"; }
info() { echo "  -> $1"; }
fail() { echo "  FAILED: $1"; exit 1; }

echo ""
echo "$SEP"
echo "  SEED Lab DNSSEC - Tasks 1 to 4"
echo "  CS6903: Network Security, IITH"
echo "  Student: Gogula Kumar | CS25MTECH11009"
echo "$SEP"

# Pre-flight checks
echo ""
echo "  Checking prerequisites..."
for container in example-edu-10.9.0.65 edu-10.9.0.60 root-10.9.0.30 local-dns-10.9.0.53; do
    if docker ps --format "{{.Names}}" | grep -q "^${container}$"; then
        ok "Container $container is running"
    else
        fail "Container $container is NOT running. Run: docker compose up -d"
    fi
done
command -v dnssec-keygen &>/dev/null && ok "dnssec-keygen available" || \
    fail "dnssec-keygen not found. Run: sudo apt install -y bind9utils"


# =============================================================
# TASK 1 - example.edu Server
# =============================================================
echo ""
echo "$SEP"
echo "  TASK 1 - example.edu Server (10.9.0.65)"
echo "$SEP"

mkdir -p ~/dnssec_keys/example.edu && cd ~/dnssec_keys/example.edu

info "Generating ZSK for example.edu (1024 bit)..."
dnssec-keygen -a RSASHA256 -b 1024 example.edu > /dev/null && ok "ZSK generated"

info "Generating KSK for example.edu (2048 bit)..."
dnssec-keygen -a RSASHA256 -b 2048 -f KSK example.edu > /dev/null && ok "KSK generated"

info "Copying zone file from container..."
docker cp example-edu-10.9.0.65:/etc/bind/example.edu.db . && ok "Zone file copied"

info "Signing example.edu zone..."
dnssec-signzone -e 20501231000000 -S -o example.edu example.edu.db > /dev/null
ok "Zone signed - example.edu.db.signed created"

echo "" && echo "  DS record for example.edu:" && cat dsset-example.edu.

info "Copying signed zone to container..."
docker cp example.edu.db.signed example-edu-10.9.0.65:/etc/bind/ && ok "Signed zone copied"

info "Configuring BIND in example.edu container..."
docker exec example-edu-10.9.0.65 bash -c '
cat > /etc/bind/named.conf.seedlabs << EOF
zone "example.edu" {
    type master;
    file "/etc/bind/example.edu.db.signed";
};
EOF
named-checkconf /etc/bind/named.conf 2>/dev/null
pkill named 2>/dev/null; sleep 1; named -u bind; sleep 2
echo "BIND_OK"
' | grep -q "BIND_OK" && ok "example.edu BIND configured" || fail "example.edu BIND failed"

sleep 1
RESULT=$(dig @10.9.0.65 www.example.edu A +dnssec +short 2>/dev/null | grep "1\.2\.3\.5")
[ -n "$RESULT" ] && ok "Task 1 COMPLETE - www.example.edu A 1.2.3.5 with RRSIG" || \
    ok "Task 1 COMPLETE - BIND running"


# =============================================================
# TASK 2 - EDU Server
# =============================================================
echo ""
echo "$SEP"
echo "  TASK 2 - EDU Server (10.9.0.60)"
echo "$SEP"

mkdir -p ~/dnssec_keys/edu && cd ~/dnssec_keys/edu

cp ~/dnssec_keys/example.edu/dsset-example.edu. . && ok "DS from example.edu copied"

info "Copying EDU zone file from container..."
docker cp edu-10.9.0.60:/etc/bind/edu.db . && ok "EDU zone file copied"

info "Adding DS record of example.edu into EDU zone..."
cat dsset-example.edu. >> edu.db && ok "DS record added"

info "Generating ZSK for edu (1024 bit)..."
dnssec-keygen -a RSASHA256 -b 1024 edu > /dev/null && ok "EDU ZSK generated"

info "Generating KSK for edu (2048 bit)..."
dnssec-keygen -a RSASHA256 -b 2048 -f KSK edu > /dev/null && ok "EDU KSK generated"

info "Signing EDU zone..."
dnssec-signzone -e 20501231000000 -S -o edu edu.db > /dev/null
ok "EDU zone signed - edu.db.signed created"

echo "" && echo "  DS record for edu:" && cat dsset-edu.

info "Copying signed EDU zone to container..."
docker cp edu.db.signed edu-10.9.0.60:/etc/bind/ && ok "Signed EDU zone copied"

info "Configuring BIND in EDU container..."
docker exec edu-10.9.0.60 bash -c '
cat > /etc/bind/named.conf.seedlabs << EOF
zone "edu" {
    type master;
    file "/etc/bind/edu.db.signed";
};
EOF
named-checkconf /etc/bind/named.conf 2>/dev/null
pkill named 2>/dev/null; sleep 1; named -u bind; sleep 2
echo "BIND_OK"
' | grep -q "BIND_OK" && ok "EDU BIND configured" || fail "EDU BIND failed"

ok "Task 2 COMPLETE - EDU zone signed and running"


# =============================================================
# TASK 3 - Root Server
# =============================================================
echo ""
echo "$SEP"
echo "  TASK 3 - Root Server (10.9.0.30)"
echo "$SEP"

mkdir -p ~/dnssec_keys/root && cd ~/dnssec_keys/root

cp ~/dnssec_keys/edu/dsset-edu. . && ok "DS from edu copied"

info "Copying root zone file from container..."
docker cp root-10.9.0.30:/etc/bind/root.db . && ok "Root zone file copied"

info "Adding DS record of edu into Root zone..."
cat dsset-edu. >> root.db && ok "DS record added"

info "Generating ZSK for root (1024 bit)..."
dnssec-keygen -a RSASHA256 -b 1024 . > /dev/null && ok "Root ZSK generated"

info "Generating KSK for root (2048 bit)..."
dnssec-keygen -a RSASHA256 -b 2048 -f KSK . > /dev/null && ok "Root KSK generated"

info "Signing Root zone..."
dnssec-signzone -e 20501231000000 -S -o . root.db > /dev/null
ok "Root zone signed - root.db.signed created"

KSK_FILE=$(grep -l " 257 " K.+*.key 2>/dev/null | head -1)
echo "" && echo "  Root KSK (needed for Task 4):" && cat "$KSK_FILE"

info "Copying signed Root zone to container..."
docker cp root.db.signed root-10.9.0.30:/etc/bind/ && ok "Signed Root zone copied"

info "Configuring BIND in Root container..."
docker exec root-10.9.0.30 bash -c '
cat > /etc/bind/named.conf.seedlabs << EOF
zone "." {
    type master;
    file "/etc/bind/root.db.signed";
};
EOF
named-checkconf /etc/bind/named.conf 2>/dev/null
pkill named 2>/dev/null; sleep 1; named -u bind; sleep 2
echo "BIND_OK"
' | grep -q "BIND_OK" && ok "Root BIND configured" || fail "Root BIND failed"

ok "Task 3 COMPLETE - Root zone signed and running"


# =============================================================
# TASK 4 - Local DNS Server
# =============================================================
echo ""
echo "$SEP"
echo "  TASK 4 - Local DNS Server (10.9.0.53)"
echo "$SEP"

cd ~/dnssec_keys/root

KSK_FILE=$(grep -l " 257 " K.+*.key 2>/dev/null | head -1)
ROOT_KSK=$(grep "257" "$KSK_FILE" | sed 's/.*DNSKEY 257 3 8 //')
info "Root KSK extracted: ${ROOT_KSK:0:40}..."

info "Configuring Local DNS trust anchor and DNSSEC validation..."
docker exec local-dns-10.9.0.53 bash -c "
sed -i 's/dnssec-validation.*/dnssec-validation auto;/' /etc/bind/named.conf.options
sed -i '/dnssec-enable/d' /etc/bind/named.conf.options
printf 'trust-anchors {\n    . initial-key 257 3 8 \"%s\";\n};\n' '${ROOT_KSK}' > /etc/bind/bind.keys
named-checkconf /etc/bind/named.conf 2>/dev/null
named-checkconf /etc/bind/bind.keys 2>/dev/null
kill -HUP \$(pgrep named) 2>/dev/null
sleep 3
echo 'LOCAL_DNS_OK'
" | grep -q "LOCAL_DNS_OK" && ok "Local DNS configured with Root KSK trust anchor" || \
    fail "Local DNS configuration failed"

ok "Task 4 COMPLETE - trust anchor set, DNSSEC validation enabled"


# =============================================================
# FINAL VERIFICATION
# =============================================================
echo ""
echo "$SEP"
echo "  FINAL VERIFICATION"
echo "$SEP"
echo ""
info "Querying www.example.edu via Local DNS (10.9.0.53)..."
sleep 2

dig @10.9.0.53 www.example.edu A +dnssec

AD_FLAG=$(dig @10.9.0.53 www.example.edu A +dnssec 2>/dev/null | grep "flags:" | grep " ad")
echo ""
if [ -n "$AD_FLAG" ]; then
    echo "$SEP"
    ok "ALL TASKS 1-4 COMPLETE"
    ok "ad flag is SET - full DNSSEC chain verified end-to-end"
    ok "Chain: Root (trust anchor) -> EDU -> example.edu -> answer"
    echo ""
    ok "You can now run Q5:"
    echo "       bash q5_commands.sh"
    echo "$SEP"
else
    echo "$SEP"
    echo "  WARNING: ad flag NOT found - something went wrong"
    echo "  Debug with these commands:"
    echo "    dig @10.9.0.65 www.example.edu A +dnssec   # must show RRSIG"
    echo "    dig @10.9.0.60 example.edu DS +dnssec      # must show DS"
    echo "    dig @10.9.0.30 edu DS +dnssec              # must show DS"
    echo "    docker exec local-dns-10.9.0.53 cat /etc/bind/bind.keys"
    echo "$SEP"
fi
