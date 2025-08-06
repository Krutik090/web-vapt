#!/bin/bash
# Quick installation test

echo "🧪 Testing VAPT Tool Installation..."

# Test binary exists and runs
if [ -x "./bin/vapt" ]; then
    echo "✅ Binary exists and is executable"
else
    echo "❌ Binary not found or not executable"
    exit 1
fi

# Test help command
if ./bin/vapt -h >/dev/null 2>&1; then
    echo "✅ Help command works"
else
    echo "❌ Help command failed"
    exit 1
fi

# Test with invalid domain (should fail gracefully)
if ./bin/vapt -d "" 2>/dev/null; then
    echo "❌ Should have failed with empty domain"
    exit 1
else
    echo "✅ Error handling works correctly"
fi

echo "🎉 Installation test completed successfully!"
echo ""
echo "Ready to use! Try:"
echo "./vapt-scan.sh example.com -v"
