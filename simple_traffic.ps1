Write-Host "Sending benign traffic..." -ForegroundColor Green

for ($i = 1; $i -le 100; $i++) {
    try {
        $response = Invoke-WebRequest -Uri "http://localhost:8080/api/Users" -UseBasicParsing -ErrorAction Stop
    } catch {
        # Silently catch blocks
    }
    try {
        $response = Invoke-WebRequest -Uri "http://localhost:8080/api/Products" -UseBasicParsing -ErrorAction Stop
    } catch {
        # Silently catch blocks
    }
    Write-Host "." -NoNewline
}

Write-Host ""
Write-Host "Traffic sent - refresh dashboard!" -ForegroundColor Green
