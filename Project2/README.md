AES Modes Visualizer

Simple Flask app to visualize AES (ECB, CBC, CFB, OFB, CTR) using a custom AES class with per-round tracing.

Quick start (Windows PowerShell):

```powershell
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000/ in your browser.

Notes:
- Padding: zero bytes plus one trailing byte containing pad length.
- Initial IV and Counter default to 16 zero bytes; change in the form.
- The display shows round key words and a sequence of 4x4 hex state matrices for each block (snapshots after SubBytes/ShiftRows/MixColumns/AddRoundKey steps).