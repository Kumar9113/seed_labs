#!/bin/bash
# =============================================================
# Q5 - DNSSEC Tampering Detection (SEED Lab)
# CS6903: Network Security, IIT Hyderabad, 2025-26
# Student: Gogula Kumar | Roll: CS25MTECH11009
#
# Adapted to use:
#   q1_dnssec_validator.py   (reusable validation module)
#   q2_recursive_resolver.py (recursive resolver)
#   q3_nonexistence_proof.py (NSEC/NSEC3 proof)
#   q4_key_lifecycle.py      (key lifecycle analyzer)
#   q5_tampering_detection.py (tampering detection demo)
#
# SEED Lab Network:
#   10.9.0.53 = Local DNS Server (DNSSEC validating resolver)
#   10.9.0.65 = example.edu Authoritative Server
#   10.9.0.60 = EDU Server
#   10.9.0.30 = Root Server
#
# HOW TO RUN:
#   source ~/dnssec_env/bin/activate
#   cd ~/DNSSEC_Assgn
#   bash q5_commands.sh
#
# PREREQUISITES:
#   1. SEED lab containers running   (docker compose up -d)
#   2. Tasks 1-4 complete            (bash seed_lab_tasks_1_to_4.sh)
#   3. ad flag verified working
#   4. All .py files in same directory
# =============================================================

SEP="============================================================"
SEP2="------------------------------------------------------------"

echo ""
echo "$SEP"
echo "  Q5 - DNSSEC Tampering Detection"
echo "  CS6903: Network Security, IIT Hyderabad"
echo "  Student: Gogula Kumar | CS25MTECH11009"
echo "$SEP"

# Pre-flight check — all required Python files must exist
for f in q1_dnssec_validator.py q2_recursive_resolver.py q3_nonexistence_proof.py q4_key_lifecycle.py q5_tampering_detection.py; do
    if [ ! -f "$f" ]; then
        echo "ERROR: $f not found. Run from the directory containing all scripts."
        exit 1
    fi
done
echo "  All required Python scripts found."


# =============================================================
# PART A - Setup: Verify full DNSSEC chain using Q1-Q4 scripts
# =============================================================

echo ""
echo "$SEP"
echo "  PART A - Setup: Local DNSSEC Environment Verification"
echo "  Full chain: Root -> EDU -> example.edu"
echo "  Using Q1, Q2, Q3, Q4 scripts against SEED Lab"
echo "$SEP"

# Flush resolver cache before baseline
docker exec local-dns-10.9.0.53 bash -c 'rndc flush' 2>/dev/null
echo ""
echo "  Resolver cache flushed."

echo ""
echo "$SEP2"
echo "  A1. Q2 - Recursive Resolver (resolution path Root->EDU->example.edu)"
echo "$SEP2"
echo "  Command: python3 q2_recursive_resolver.py example.edu A"
echo ""
python3 q2_recursive_resolver.py example.edu A

echo ""
echo "$SEP2"
echo "  A2. Q4 - Key Lifecycle Analysis of example.edu"
echo "$SEP2"
echo "  Command: python3 q4_key_lifecycle.py example.edu"
echo ""
python3 q4_key_lifecycle.py example.edu

echo ""
echo "$SEP2"
echo "  A3. Q3 - Authenticated Denial of Existence (NSEC/NSEC3 proof)"
echo "$SEP2"
echo "  Command: python3 q3_nonexistence_proof.py nonexistent.example.edu A"
echo ""
python3 q3_nonexistence_proof.py nonexistent.example.edu A

echo ""
echo "$SEP2"
echo "  A4. Q1 - DNSSEC Validation (Baseline BEFORE Tampering)"
echo "$SEP2"
echo "  Command: python3 q1_dnssec_validator.py example.edu A"
echo ""
python3 q1_dnssec_validator.py example.edu A

echo ""
echo "$SEP2"
echo "  A5. dig Baseline - ad flag must be SET before tampering"
echo "$SEP2"
echo "  Command: dig @10.9.0.53 www.example.edu A +dnssec"
echo ""
dig @10.9.0.53 www.example.edu A +dnssec


# =============================================================
# PART B - Tampering: Change A record IP without re-signing
# =============================================================

echo ""
echo "$SEP"
echo "  PART B - Tampering with DNS Records"
echo "  Modification : A record IP changed 1.2.3.5 -> 9.9.9.9"
echo "  RRSIG        : NOT updated (attacker has no ZSK private key)"
echo "  This simulates a real cache poisoning / MITM attack"
echo "$SEP"

echo ""
echo "  Flushing resolver cache before tampering..."
docker exec local-dns-10.9.0.53 bash -c 'rndc flush' 2>/dev/null

echo ""
echo "  Modifying zone file inside example.edu container..."
docker exec example-edu-10.9.0.65 bash -c '
    cp /etc/bind/example.edu.db.signed /etc/bind/example.edu.db.signed.bak
    sed -i "s/1\.2\.3\.5/9.9.9.9/g" /etc/bind/example.edu.db.signed
    echo "  Changed : 1.2.3.5 -> 9.9.9.9 in zone file"
    echo "  Verifying change:"
    grep "www" /etc/bind/example.edu.db.signed | grep -v RRSIG | head -2
    pkill named && sleep 1 && named -u bind && sleep 2
    echo "  BIND restarted - now serving tampered zone"
    echo "  RRSIG still covers original IP 1.2.3.5 (NOT re-signed)"
'
sleep 1

echo ""
echo "  Tamper summary:"
echo "    Original IP : 1.2.3.5"
echo "    Tampered IP : 9.9.9.9  <- modified without re-signing RRSIG"
echo "    RRSIG       : Unchanged (attacker cannot re-sign without ZSK)"


# =============================================================
# PART C - Query and Verification after tampering
# =============================================================

echo ""
echo "$SEP"
echo "  PART C - Query and Verification After Tampering"
echo "$SEP"

echo ""
echo "$SEP2"
echo "  C1. dig - Direct query to example.edu server (NO DNSSEC validation)"
echo "$SEP2"
echo "  Command: dig @10.9.0.65 www.example.edu A +dnssec"
echo "  Expected: NOERROR - returns FAKE IP 9.9.9.9, RRSIG still present"
echo "            (server blindly serves tampered data, no validation)"
echo ""
dig @10.9.0.65 www.example.edu A +dnssec

echo ""
echo "$SEP2"
echo "  C2. dig - Via Local DNS (DNSSEC VALIDATING resolver)"
echo "$SEP2"
echo "  Command: dig @10.9.0.53 www.example.edu A +dnssec"
echo "  Expected: SERVFAIL - ad flag NOT SET - tampering DETECTED"
echo ""
dig @10.9.0.53 www.example.edu A +dnssec

echo ""
echo "$SEP2"
echo "  C3. Q1 Custom Validator (q1_dnssec_validator.py) - After Tampering"
echo "$SEP2"
echo "  Command: python3 q1_dnssec_validator.py example.edu A"
echo "  Expected: DNSSEC Validation: INVALID - RRSIG Verification FAILED"
echo ""
python3 q1_dnssec_validator.py example.edu A

echo ""
echo "$SEP2"
echo "  C4. Q5 Full Tampering Demo (q5_tampering_detection.py)"
echo "$SEP2"
echo "  Command: python3 q5_tampering_detection.py example.edu A --tamper ip"
echo ""
python3 q5_tampering_detection.py example.edu A --tamper ip


# =============================================================
# PART D - Analysis
# =============================================================

echo ""
echo "$SEP"
echo "  PART D - Analysis - Why DNSSEC Caught the Tampering"
echo "$SEP"
echo ""
echo "  Domain  : example.edu (SEED Lab local zone)"
echo "  Record  : A"
echo "  Tamper  : IP changed 1.2.3.5 -> 9.9.9.9 (RRSIG NOT re-signed)"
echo ""
echo "  1. What response is returned by the resolver?"
echo "     Direct  @10.9.0.65 (no validation) : NOERROR - serves fake 9.9.9.9"
echo "     Via     @10.9.0.53 (validates)      : SERVFAIL - tampering detected"
echo "     A DNSSEC-validating resolver ALWAYS returns SERVFAIL on bad RRSIG"
echo ""
echo "  2. Is the response accepted or rejected?"
echo "     @10.9.0.65 (authoritative, no check) : ACCEPTED (NOERROR)"
echo "     @10.9.0.53 (local DNS, validates)    : REJECTED (SERVFAIL)"
echo ""
echo "  3. What happens to the AD (Authenticated Data) flag?"
echo "     Before tampering : AD = 1  (full chain Root->EDU->example.edu valid)"
echo "     After  tampering : AD = 0  (RRSIG mismatch clears AD flag)"
echo "     RFC 4035 s3.2.3  : AD MUST be cleared if any RRSIG fails"
echo ""
echo "  4. Does your custom Q1 validator (q1_dnssec_validator.py) accept or reject?"
echo "     REJECTED - DNSSEC Validation: INVALID"
echo "     Step where failure is reported: RRSIG Verification FAILED"
echo ""
echo "  5. Exact step where validation fails:"
echo "     Step 3 - RRSIG Verification"
echo "     The RRSIG was computed over original A record (1.2.3.5)."
echo "     When verified against tampered record (9.9.9.9) using DNSKEY,"
echo "     the cryptographic check fails."
echo "     dns.dnssec.validate() raises ValidationFailure."
echo ""
echo "  6. Why does DNSSEC validation fail in this scenario?"
echo "     DNSSEC uses public-key cryptography (RSASHA256, Algorithm 8)."
echo "     The ZSK private key signs each RRset producing an RRSIG."
echo "     RRSIG commits to the exact wire-format bytes of the signed data."
echo "     Attacker changed IP -> changed wire-format bytes."
echo "     Attacker does NOT have ZSK private key -> cannot re-sign."
echo "     Old RRSIG no longer matches new data -> validation fails."
echo "     Chain of Trust (Root->EDU->example.edu) is intact but"
echo "     the RRset content is forged -> DNSSEC catches it immediately."
echo ""
echo "$SEP"


# =============================================================
# RESTORE - bring zone back to original state
# =============================================================

echo ""
echo "  Restoring original zone file to clean state..."
docker exec example-edu-10.9.0.65 bash -c '
    cp /etc/bind/example.edu.db.signed.bak /etc/bind/example.edu.db.signed
    pkill named && sleep 1 && named -u bind && sleep 2
    echo "  Zone restored to original 1.2.3.5"
'
docker exec local-dns-10.9.0.53 bash -c 'rndc flush' 2>/dev/null
sleep 1

echo ""
echo "  Verifying restore - AD flag and 1.2.3.5 should return:"
dig @10.9.0.53 www.example.edu A +dnssec | grep -E "status|flags|1\.2\.3\.5"

echo ""
echo "  Q5 Demonstration Complete."
echo "  Student: Gogula Kumar | CS25MTECH11009"
echo ""
