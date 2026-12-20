#!/bin/bash
# Tailscale Monitor startup script

cd "$(dirname "$0")"

# Controleer of virtual environment bestaat
if [ ! -d "venv" ]; then
    echo "Virtual environment aanmaken..."
    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt
else
    source venv/bin/activate
fi

echo "Tailscale Monitor starten op http://127.0.0.1:5000"
echo "Druk op Ctrl+C om te stoppen"
echo ""

python app.py
