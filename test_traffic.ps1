Write-Host "Sending benign traffic..." -ForegroundColor Green
for ($i = 1; $i -le 10; $i++) {
    Invoke-WebRequest -Uri "http://localhost:8080/api/Users" -UseBasicParsing -ErrorAction SilentlyContinue | Out-Null
    Write-Host "." -NoNewline
}
Write-Host ""
Write-Host "Sending attack..." -ForegroundColor Red
Invoke-WebRequest -Uri "http://localhost:8080/api/Users?id=test" -UseBasicParsing -ErrorAction SilentlyContinue | Out-Null
Write-Host "Done! Refresh dashboard now."
