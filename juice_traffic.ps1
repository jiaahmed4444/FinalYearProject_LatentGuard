Write-Host "Sending benign Juice Shop traffic..." -ForegroundColor Green

for ($i = 1; $i -le 100; $i++) {
    Invoke-WebRequest -Uri "http://localhost:8080/api/Users" -UseBasicParsing -ErrorAction SilentlyContinue | Out-Null
    Invoke-WebRequest -Uri "http://localhost:8080/api/Products?search=juice" -UseBasicParsing -ErrorAction SilentlyContinue | Out-Null
    Invoke-WebRequest -Uri "http://localhost:8080/rest/products/search" -Method Post -Body '{"query":"apple"}' -ContentType "application/json" -UseBasicParsing -ErrorAction SilentlyContinue | Out-Null
    Write-Host "." -NoNewline
}

Write-Host ""
Write-Host "Benign traffic sent! Check dashboard..." -ForegroundColor Green
