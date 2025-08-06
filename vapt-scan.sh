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
# Change this path if your music folder is elsewhere
SONG_DIR="$HOME/bolly_romance"

# Select a random song (mp3 or m4a files)
SONG_FILE=$(find "$SONG_DIR" -type f \( -iname "*.mp3" -o -iname "*.m4a" \) | shuf -n 1)

# Check if mpv is installed
if ! command -v mpv &> /dev/null; then
    echo "[Warning] mpv player not found, background music will not play."
    MUSIC_PID=""
else
    # Play the random song in the background, no video output
    mpv --no-video "$SONG_FILE" &

    MUSIC_PID=$!
fi

DOMAIN=$1
shift
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
OUTPUT_DIR="./reports"
OUTPUT_FILE="$OUTPUT_DIR/vapt_${DOMAIN}_${TIMESTAMP}"

mkdir -p "$OUTPUT_DIR"

echo "🚀 Starting VAPT scan for $DOMAIN"
echo "🎵 Playing background music: $(basename "$SONG_FILE")"
echo "📁 Output will be saved to: $OUTPUT_FILE.*"
echo ""

# Run the actual scan with passed options
./bin/vapt -d "$DOMAIN" -o "$OUTPUT_FILE" "$@"

SCAN_EXIT_CODE=$?

# Stop background music if it was started
if [ -n "$MUSIC_PID" ]; then
    kill $MUSIC_PID 2>/dev/null
fi

echo ""
if [ $SCAN_EXIT_CODE -eq 0 ]; then
    echo "✅ Scan completed successfully!"
    echo "📊 Reports generated:"
    ls -la "$OUTPUT_FILE".* 2>/dev/null || echo "No report files found"
else
    echo "❌ Scan failed with exit code: $SCAN_EXIT_CODE"
fi
