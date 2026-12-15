@echo off
cd /d %~dp0
where py >nul 2>nul
if errorlevel 1 (
  echo Python belum terpasang. Install Python 3.10+ terlebih dahulu.
  pause
  exit /b 1
)
if not exist .venv\Scripts\python.exe py -m venv .venv
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
if errorlevel 1 (
  echo Gagal memasang dependency. Periksa koneksi internet dan coba lagi.
  pause
  exit /b 1
)
echo.
echo RentalKu berjalan di http://127.0.0.1:5000
 echo Untuk HP di Wi-Fi yang sama, gunakan http://IP-KOMPUTER:5000
 echo Tekan Ctrl+C untuk menghentikan server.
waitress-serve --listen=0.0.0.0:5000 wsgi:app
pause
