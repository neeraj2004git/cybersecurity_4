#!/bin/bash
# port_report.sh - Simple Port Scanner
# CampusPe Cybersecurity Assignment

# Check if target IP was provided
if [ -z "$1" ]; then
    echo "Usage: $0 <target-ip>"
    echo "Example: $0 192.168.1.1"
    exit 1
fi

TARGET="$1"
DATE=$(date +"%Y%m%d_%H%M%S")
OUTPUT_FILE="scan_${TARGET}_${DATE}.txt"
PORTS=(21 22 80 443 3306)
OPEN_COUNT=0

echo "========================================"
echo "  Port Scanner Report"
echo "  Target : $TARGET"
echo "  Date   : $(date)"
echo "========================================"
echo ""

# Write header to output file
{
    echo "Port Scan Report"
    echo "Target : $TARGET"
    echo "Date   : $(date)"
    echo "========================================"
} > "$OUTPUT_FILE"

# Scan each port
for PORT in "${PORTS[@]}"; do
    # Use /dev/tcp to attempt connection with 1 second timeout
    if timeout 1 bash -c "echo >/dev/tcp/$TARGET/$PORT" 2>/dev/null; then
        STATUS="OPEN"
        ((OPEN_COUNT++))
    else
        STATUS="CLOSED"
    fi

    LINE="Port $PORT : $STATUS"
    echo "$LINE"
    echo "$LINE" >> "$OUTPUT_FILE"
done

# Summary
echo ""
echo "========================================"
echo "  Summary: $OPEN_COUNT open port(s) found"
echo "========================================"
echo ""
echo "Results saved to: $OUTPUT_FILE"

{
    echo "========================================"
    echo "Summary: $OPEN_COUNT open port(s) found"
} >> "$OUTPUT_FILE"
