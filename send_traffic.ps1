# Benign traffic
Write-Host "Sending benign Juice Shop traffic..." -ForegroundColor Green
for ($i = 1; $i -le 30; $i++) {
    curl -s http://localhost:8080/api/Users | Out-Null
    curl -s "http://localhost:8080/api/Products?search=juice" | Out-Null
    curl -s http://localhost:8080/rest/products/search -Method Post -Body '{"query":"apple"}' -ContentType "application/json" | Out-Null
    Write-Host "." -NoNewline
}
Write-Host ""
Write-Host "Benign traffic sent" -ForegroundColor Green

# Attack traffic
Write-Host "Sending attack traffic..." -ForegroundColor Red
curl -s "http://localhost:8080/api/Users?id=1' OR '1'='1" | Out-Null
curl -s "http://localhost:8080/search?q=%3Cscript%3Ealert%281%29%3C/script%3E" | Out-Null
curl -s "http://localhost:8080/api/file?name=;ls;" | Out-Null
Write-Host "Attack traffic sent" -ForegroundColor Red

Write-Host "Now go refresh the dashboard!" -ForegroundColor Cyan
