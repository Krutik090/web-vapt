#!/bin/bash

echo "🛡️ Building Enhanced VAPT Tool with Module Structure Fix"
echo "================================================================="

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Function to print colored output
print_status() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Check if running on Kali Linux
print_status "Checking operating system..."
if grep -q "kali" /etc/os-release 2>/dev/null; then
    print_success "Kali Linux detected"
elif grep -q "ubuntu\|debian" /etc/os-release 2>/dev/null; then
    print_warning "Ubuntu/Debian detected - some Kali-specific tools may need manual installation"
else
    print_warning "Non-Debian based system - tools may need manual installation"
fi

# Clean up any existing build artifacts
print_status "Cleaning up existing build artifacts..."
rm -rf bin/ go.sum
go clean -cache -modcache 2>/dev/null || true

# Create directory structure
print_status "Creating directory structure..."
mkdir -p bin
mkdir -p internal/core
mkdir -p configs
mkdir -p reports
mkdir -p wordlists
mkdir -p temp
mkdir -p logs
print_success "Directory structure created"

# Copy configuration file
if [ -f "vapt.yaml" ]; then
    cp vapt.yaml configs/
    print_success "Configuration file copied to configs/"
fi

# Create wordlists if not exists
if [ ! -f "wordlists/subdomains.txt" ]; then
    print_status "Creating sample wordlist..."
    cat > wordlists/subdomains.txt << 'EOF'
www
mail
ftp
admin
api
blog
shop
test
dev
staging
app
mobile
portal
dashboard
webmail
support
docs
wiki
forum
assets
static
cdn
backup
old
beta
demo
git
db
mysql
redis
monitor
status
api-docs
swagger
health
metrics
grafana
kibana
jenkins
gitlab
vpn
proxy
EOF
    print_success "Sample wordlist created at wordlists/subdomains.txt"
fi

# Check for essential tools
print_status "Checking essential tools..."
MISSING_TOOLS=()

check_tool() {
    if command -v "$1" &> /dev/null; then
        print_success "$1 is available"
    else
        print_warning "$1 is not available"
        MISSING_TOOLS+=("$1")
    fi
}

# Essential system tools
check_tool "go"
check_tool "git"

# Essential Kali tools
check_tool "nmap"
check_tool "whois"
check_tool "dig"

# Optional but recommended tools
check_tool "nikto"
check_tool "gobuster"
check_tool "nuclei"
check_tool "amass"
check_tool "subfinder"
check_tool "httpx"

if [ ${#MISSING_TOOLS[@]} -gt 0 ]; then
    print_warning "Some tools are missing: ${MISSING_TOOLS[*]}"
fi

# Check Go version
print_status "Checking Go version..."
if command -v go &> /dev/null; then
    GO_VERSION=$(go version | grep -oP 'go\d+\.\d+' | sed 's/go//')
    MIN_VERSION="1.19"
    if [ "$(printf '%s\n' "$MIN_VERSION" "$GO_VERSION" | sort -V | head -n1)" = "$MIN_VERSION" ]; then
        print_success "Go version $GO_VERSION is compatible"
    else
        print_warning "Go version $GO_VERSION may not be compatible (minimum: $MIN_VERSION)"
    fi
else
    print_error "Go is not installed!"
    echo "Install Go from: https://golang.org/dl/"
    exit 1
fi

# Move Go source files to correct locations
print_status "Organizing source files..."

# Move core files to internal/core directory
CORE_FILES=(
    "core_engine.go"
    "kali_tools.go" 
    "advanced_recon.go"
    "advanced_subdomain.go"
    "advanced_portscan.go"
    "service_vuln_scan.go"
    "enhanced_reporting.go"
)

for file in "${CORE_FILES[@]}"; do
    if [ -f "$file" ]; then
        mv "$file" internal/core/
        print_success "Moved $file to internal/core/"
    elif [ ! -f "internal/core/$file" ]; then
        print_warning "$file not found - may cause compilation issues"
    fi
done

# Ensure main.go stays in root
if [ ! -f "main.go" ]; then
    print_error "main.go not found in root directory!"
    exit 1
fi

# Initialize/fix Go module
print_status "Fixing Go module..."
if [ -f "go.mod" ]; then
    rm go.mod
fi

# Initialize fresh Go module
go mod init vapt-tool
print_success "Go module initialized as 'vapt-tool'"

# Update main.go import path
print_status "Updating import paths in main.go..."
sed -i 's|github.com/vapt-tool/internal/core|vapt-tool/internal/core|g' main.go
sed -i 's|github.com/vapt-tool/internal/modules/.*|vapt-tool/internal/core|g' main.go
print_success "Import paths updated"

# Add dependencies
print_status "Adding dependencies..."
go get gopkg.in/yaml.v2 2>/dev/null || true
go mod tidy

# Build the application with enhanced features
print_status "Building Enhanced VAPT Tool..."
BUILD_TIME=$(date -u '+%Y-%m-%d %H:%M:%S UTC')
GIT_COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo 'unknown')
VERSION="v2.0.0-$(date +%Y%m%d)"

# Build with version information
go build -ldflags="-s -w -X 'main.version=$VERSION' -X 'main.buildTime=$BUILD_TIME' -X 'main.gitCommit=$GIT_COMMIT'" -o bin/vapt main.go

if [ $? -eq 0 ] && [ -f "bin/vapt" ]; then
    chmod +x bin/vapt
    print_success "Build completed successfully!"
    
    # Test the binary
    print_status "Testing binary..."
    if ./bin/vapt -h >/dev/null 2>&1; then
        print_success "Binary test passed"
    else
        print_warning "Binary test failed, but file exists"
    fi
    
    # Create convenience scripts
    print_status "Creating convenience scripts..."
    
    # Create vapt-scan.sh
    cat > vapt-scan.sh << 'EOF'
#!/bin/bash
# Enhanced VAPT Tool - Quick Scan Script with Bollywood Music Playback

# Check if domain argument is given
if [ $# -eq 0 ]; then
    echo "Usage: $0 <domain> [options]"
    echo "Examples:"
    echo "  $0 example.com"
    echo "  $0 example.com -v -aggressive"
    echo "  $0 example.com -stealth -t 20"
    exit 1
fi

# Directory where your Bollywood romantic songs (2010-2015) are stored
SONG_DIR="$HOME/bollywood"

# Select a random song (mp3 or m4a files)
SONG_FILE=$(find "$SONG_DIR" -type f \( -iname "*.mp3" -o -iname "*.m4a" \) 2>/dev/null | shuf -n 1)

# Check if mpv is installed and song file is found
if ! command -v mpv &> /dev/null; then
    echo "[Warning] mpv player not found, background music will not play."
    echo "Install with: sudo apt install mpv"
    MUSIC_PID=""
elif [ -z "$SONG_FILE" ]; then
    echo "[Warning] No music files found in $SONG_DIR. No background music will be played."
    echo "Create the directory and add some Bollywood songs (2010-2015):"
    echo "  mkdir -p $SONG_DIR"
    echo "  # Add your .mp3/.m4a files to $SONG_DIR"
    MUSIC_PID=""
else
    # Play the random song in the background, no video output
    echo "🎵 Playing background music: $(basename "$SONG_FILE")"
    mpv --no-video --volume=30 "$SONG_FILE" --loop=inf &
    MUSIC_PID=$!
fi

DOMAIN=$1
shift
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
OUTPUT_DIR="./reports"
OUTPUT_FILE="$OUTPUT_DIR/vapt_${DOMAIN}_${TIMESTAMP}"

mkdir -p "$OUTPUT_DIR"

echo "🚀 Starting VAPT scan for $DOMAIN"
echo "📁 Output will be saved to: $OUTPUT_FILE.*"
echo ""

# Run the actual scan with passed options
./bin/vapt -d "$DOMAIN" -o "$OUTPUT_FILE" "$@"

SCAN_EXIT_CODE=$?

# Stop background music if it was started
if [ -n "$MUSIC_PID" ]; then
    kill $MUSIC_PID 2>/dev/null
    echo "🎵 Background music stopped"
fi

echo ""
if [ $SCAN_EXIT_CODE -eq 0 ]; then
    echo "✅ Scan completed successfully!"
    echo "📊 Reports generated:"
    ls -la "$OUTPUT_FILE".* 2>/dev/null || echo "No report files found"
    echo ""
    echo "📄 Open these reports:"
    echo "  🌐 HTML Report: $OUTPUT_FILE.html"
    echo "  📋 JSON Report: $OUTPUT_FILE.json"
    echo "  📄 XML Report: $OUTPUT_FILE.xml"
    if [ -f "$OUTPUT_FILE.html" ]; then
        echo ""
        echo "💡 Quick view: firefox $OUTPUT_FILE.html"
    fi
else
    echo "❌ Scan failed with exit code: $SCAN_EXIT_CODE"
    echo ""
    echo "🔍 Troubleshooting:"
    echo "  • Check if the domain is valid and accessible"
    echo "  • Ensure you have proper permissions"
    echo "  • Try with debug mode: $0 $DOMAIN -debug"
fi
EOF
    chmod +x vapt-scan.sh
    
    # Create test script
    cat > test-install.sh << 'EOF'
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
EOF
    chmod +x test-install.sh
    
    print_success "Convenience scripts created"
    
    # Display final information
    echo ""
    echo "================================================================="
    print_success "Enhanced VAPT Tool built and tested successfully!"
    echo ""
    print_status "📁 Installation Summary:"
    echo "   Binary: ./bin/vapt"
    echo "   Config: ./configs/vapt.yaml" 
    echo "   Logs:   ./logs/"
    echo "   Reports: ./reports/"
    echo "   Scripts: ./vapt-scan.sh, ./test-install.sh"
    echo ""
    print_status "🚀 Quick Start Commands:"
    echo "   ./test-install.sh                    # Test installation"
    echo "   ./vapt-scan.sh example.com -v       # Quick scan with verbose"
    echo "   ./bin/vapt -d example.com -debug    # Debug mode scan"
    echo "   ./bin/vapt -h                       # Show all options"
    echo ""
    print_status "🔧 Key Improvements:"
    echo "   ✅ Fixed module import path issues"
    echo "   ✅ Enhanced subdomain enumeration with multiple sources"
    echo "   ✅ Improved tool integration with fallback mechanisms" 
    echo "   ✅ Better debugging and logging capabilities"
    echo "   ✅ Professional HTML reporting with risk scoring"
    echo ""
    print_status "⚠️ Security Reminder:"
    echo "   Only scan domains you own or have explicit permission to test."
    
else
    print_error "Build failed!"
    echo ""
    echo "🔍 Troubleshooting steps:"
    echo "1. Check Go version: go version"
    echo "2. Verify source files are in correct locations:"
    echo "   - main.go should be in root directory"
    echo "   - *.go files should be in internal/core/"
    echo "3. Clean and rebuild:"
    echo "   rm -rf bin/ go.sum && go clean -cache"
    echo "   go mod tidy && go build -o bin/vapt main.go"
    echo "4. Check for Go compilation errors above"
    exit 1
fi