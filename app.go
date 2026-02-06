package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	gruntime "runtime"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

type App struct {
	ctx context.Context
}

func NewApp() *App {
	return &App{}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
}

type Threat struct {
	Type        string `json:"type"`
	Line        string `json:"line"`
	Description string `json:"description"`
}

type Report struct {
	TotalLines    int            `json:"totalLines"`
	Threats       []Threat       `json:"threats"`
	ErrorCount    map[string]int `json:"errorCount"`
	AIAnalysis    string         `json:"aiAnalysis"`
	HasAIAnalysis bool           `json:"hasAIAnalysis"`
}

var (
	sqlRegexps = compileRegexps([]string{
		`(?i)'.*?\s+(OR|AND)\s+.*?=.*?`,
		`(?i)'[^']*'\s+(OR|AND)\s+`,
		`(?i)'.*?--`,
		`(?i)\b(OR|AND)\s+[^&\s]*['"][^'"]*['"]\s*=\s*['"][^'"]*['"]`,
		`(?i)\bUNION\s+(ALL\s+)?SELECT\b`,
		`(?i)\b(WAITFOR\s+DELAY|SLEEP|BENCHMARK)\b`,
		`(?i)\b(DROP|CREATE|ALTER|INSERT|UPDATE|DELETE)\s+(TABLE|DATABASE|USER)\b`,
		`(?i)(information_schema|sys\.objects|pg_catalog)\b.*?FROM\b`,
		`(?i)\bxp_cmdshell\s*\(|\bexec\s+\w+`,
	})
	xssPatterns = []string{
		"<script", "javascript:", "onerror=", "onload=", "<iframe",
		"eval(", "document.cookie", "alert(", "onmouseover=",
		"onclick=", "onfocus=", "vbscript:",
	}
	pathTraversalRegexps = compileRegexps([]string{
		`\.\./`, `\.\.\\`, `%2e%2e/`, `%2e%2e\\`,
		`(?i)(etc/passwd|win\.ini|boot\.ini|system32|WEB-INF/web\.xml)`,
		`file:///`,
	})
	scannerRegexps = compileRegexps([]string{
		`(?i)(sqlmap|nmap|nikto|burp|metasploit|acunetix|nessus|zaproxy|owasp zap|wpscan|masscan|dirbuster|gobuster|feroxbuster|wfuzz)`,
	})
	commandInjectionRegexps = compileRegexps([]string{
		"[;|&`]\\s*\\b(ls|dir|cat|type|whoami|id|uname|ifconfig|ipconfig|pwd|echo)\\b",
		`\$\((ls|cat|whoami|id|uname)\)`,
		`(?i)\b(curl|wget|bash|sh)\s+https?://`,
		`>\s*/(dev|tmp)/`,
	})
	errorPatterns = map[string]*regexp.Regexp{
		"404": regexp.MustCompile(`\s404\s`),
		"500": regexp.MustCompile(`\s500\s`),
		"403": regexp.MustCompile(`\s403\s`),
		"502": regexp.MustCompile(`\s502\s`),
		"503": regexp.MustCompile(`\s503\s`),
	}
)

func compileRegexps(patterns []string) []*regexp.Regexp {
	regexps := make([]*regexp.Regexp, len(patterns))
	for i, p := range patterns {
		regexps[i] = regexp.MustCompile(p)
	}
	return regexps
}

func escapeHTML(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, `"`, "&quot;")
	s = strings.ReplaceAll(s, "'", "&#39;")
	return s
}

func sanitizeLine(line string) string {
	line = strings.ReplaceAll(line, "alert(1)", "[XSS_PAYLOAD_ALERT1]")
	line = strings.ReplaceAll(line, "alert ( 1 )", "[XSS_PAYLOAD_ALERT1]")
	line = strings.ReplaceAll(line, "alert (1)", "[XSS_PAYLOAD_ALERT1]")
	line = strings.ReplaceAll(line, "alert( 1 )", "[XSS_PAYLOAD_ALERT1]")
	line = strings.ReplaceAll(line, "eval(", "[JS_EVAL]")
	line = strings.ReplaceAll(line, "prompt(", "[JS_PROMPT]")
	line = strings.ReplaceAll(line, "confirm(", "[JS_CONFIRM]")
	return line
}

func (a *App) SelectFile() (string, error) {
	file, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Выберите лог-файл",
		Filters: []runtime.FileFilter{
			{
				DisplayName: "Лог-файлы (*.txt, *.json)",
				Pattern:     "*.txt;*.json",
			},
		},
	})
	return file, err
}

func (a *App) AnalyzeFile(filePath string, apiKey string) (Report, error) {
	content, err := os.ReadFile(filePath)
	if err != nil {
		return Report{}, fmt.Errorf("не удалось прочитать файл: %v", err)
	}
	report := analyzeLog(strings.NewReader(string(content)))
	if apiKey != "" && len(report.Threats) > 0 {
		report.AIAnalysis = getAIAnalysis(apiKey, report.Threats)
		report.HasAIAnalysis = true
	}
	return report, nil
}

func analyzeLog(file io.Reader) Report {
	report := Report{
		Threats:    []Threat{},
		ErrorCount: make(map[string]int),
	}
	scanner := bufio.NewScanner(file)
	lineNum := 0
	isWeb := false
	var lines []string
	for scanner.Scan() {
		line := scanner.Text()
		lines = append(lines, line)
		if !isWeb && lineNum < 20 {
			if isWebLog(line) {
				isWeb = true
			}
		}
		lineNum++
	}
	for _, originalLine := range lines {
		for code, re := range errorPatterns {
			if re.MatchString(originalLine) {
				report.ErrorCount[code]++
			}
		}
		pathTraversalDetected := false
		for _, re := range pathTraversalRegexps {
			if re.MatchString(originalLine) {
				report.Threats = append(report.Threats, Threat{
					Type:        "Path Traversal",
					Line:        truncate(escapeHTML(sanitizeLine(originalLine)), 150),
					Description: "Попытка обхода директорий",
				})
				pathTraversalDetected = true
				break
			}
		}
		if pathTraversalDetected {
			continue
		}
		scannerDetected := false
		for _, re := range scannerRegexps {
			if re.MatchString(originalLine) {
				report.Threats = append(report.Threats, Threat{
					Type:        "Scanner Detected",
					Line:        truncate(escapeHTML(sanitizeLine(originalLine)), 150),
					Description: "Обнаружен сканер уязвимостей",
				})
				scannerDetected = true
				break
			}
		}
		if scannerDetected {
			continue
		}
		decodedLine := originalLine
		if strings.Contains(originalLine, "%") {
			if unescaped, err := url.QueryUnescape(originalLine); err == nil {
				decodedLine = unescaped
			}
		}
		if isWeb {
			sqlDetected := false
			for _, re := range sqlRegexps {
				if re.MatchString(decodedLine) {
					report.Threats = append(report.Threats, Threat{
						Type:        "SQL Injection",
						Line:        truncate(escapeHTML(sanitizeLine(originalLine)), 150),
						Description: "Обнаружена попытка SQL-инъекции",
					})
					sqlDetected = true
					break
				}
			}
			if sqlDetected {
				continue
			}
			xssDetected := false
			lowerLine := strings.ToLower(decodedLine)
			for _, pattern := range xssPatterns {
				if strings.Contains(lowerLine, strings.ToLower(pattern)) {
					report.Threats = append(report.Threats, Threat{
						Type:        "XSS Attack",
						Line:        truncate(escapeHTML(sanitizeLine(originalLine)), 150),
						Description: "Обнаружена попытка XSS-атаки",
					})
					xssDetected = true
					break
				}
			}
			if xssDetected {
				continue
			}
			cmdDetected := false
			for _, re := range commandInjectionRegexps {
				if re.MatchString(decodedLine) {
					report.Threats = append(report.Threats, Threat{
						Type:        "Command Injection",
						Line:        truncate(escapeHTML(sanitizeLine(originalLine)), 150),
						Description: "Попытка внедрения команды",
					})
					cmdDetected = true
					break
				}
			}
			if cmdDetected {
				continue
			}
		}
	}
	report.TotalLines = lineNum
	return report
}

func isWebLog(line string) bool {
	return strings.Contains(line, "GET /") ||
		strings.Contains(line, "POST /") ||
		strings.Contains(line, "HTTP/1.") ||
		strings.Contains(line, " 200 ") ||
		strings.Contains(line, " 404 ") ||
		strings.Contains(line, " 500 ")
}

func getAIAnalysis(apiKey string, threats []Threat) string {
	threatTypes := make(map[string]int)
	for _, t := range threats {
		threatTypes[t.Type]++
	}
	var sb strings.Builder
	for typ, cnt := range threatTypes {
		sb.WriteString(fmt.Sprintf("- %s: %d раз\n", typ, cnt))
	}
	prompt := fmt.Sprintf(`Ты - эксперт по кибербезопасности. Проанализируй следующие угрозы, найденные в логах веб-сервера:
%s
Дай краткие рекомендации администратору на русском языке (максимум 200 слов). Укажи:
1. Насколько критична ситуация
2. Первые шаги для защиты
3. Долгосрочные меры`, sb.String())
	reqBody := map[string]interface{}{
		"model": "mistralai/mistral-small-3.1-24b-instruct:free",
		"messages": []map[string]string{
			{"role": "user", "content": prompt},
		},
	}
	data, _ := json.Marshal(reqBody)
	req, _ := http.NewRequest("POST", "https://openrouter.ai/api/v1/chat/completions", bytes.NewBuffer(data))
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return "Ошибка подключения к ИИ"
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Sprintf("Ошибка ИИ (код %d). Проверьте API-ключ.", resp.StatusCode)
	}
	var res struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	json.NewDecoder(resp.Body).Decode(&res)
	if len(res.Choices) > 0 {
		return res.Choices[0].Message.Content
	}
	return "Пустой ответ от ИИ"
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

type SystemScanResult struct {
	SuspiciousProcesses []SuspiciousProcess `json:"suspiciousProcesses"`
	SuspiciousFiles     []SuspiciousFile    `json:"suspiciousFiles"`
	TotalProcesses      int                 `json:"totalProcesses"`
	TotalFilesScanned   int                 `json:"totalFilesScanned"`
}

type SuspiciousProcess struct {
	Name        string `json:"name"`
	PID         int    `json:"pid"`
	Path        string `json:"path"`
	Reason      string `json:"reason"`
	DangerLevel string `json:"dangerLevel"`
	Source      string `json:"source"`
}

type SuspiciousFile struct {
	Path        string  `json:"path"`
	Reason      string  `json:"reason"`
	Size        int64   `json:"size"`
	Entropy     float64 `json:"entropy"`
	DangerLevel string  `json:"dangerLevel"`
	Source      string  `json:"source"`
}

func (a *App) ScanSystem(vtApiKey string) (SystemScanResult, error) {
	result := SystemScanResult{
		SuspiciousProcesses: []SuspiciousProcess{},
		SuspiciousFiles:     []SuspiciousFile{},
	}

	localProcesses, err := scanProcesses()
	if err != nil {
		return result, fmt.Errorf("ошибка локального сканирования процессов: %v", err)
	}
	localFiles, scannedCount := scanFiles()

	result.TotalProcesses = getTotalProcessCount()
	result.TotalFilesScanned = scannedCount

	seenFiles := make(map[string]bool)

	for _, file := range localFiles {
		fileName := filepath.Base(file.Path)
		if !seenFiles[fileName] {
			seenFiles[fileName] = true
			result.SuspiciousFiles = append(result.SuspiciousFiles, file)
		}
	}

	if vtApiKey != "" {
		vtSuspiciousProcesses, err := checkProcessesOnVirusTotal(localProcesses, vtApiKey)
		if err != nil {
			fmt.Printf("Ошибка проверки процессов через VT: %v\n", err)
		}
		vtSuspiciousFiles, err := checkFilesOnVirusTotal(localFiles, vtApiKey)
		if err != nil {
			fmt.Printf("Ошибка проверки файлов через VT: %v\n", err)
		}

		for _, file := range vtSuspiciousFiles {
			fileName := filepath.Base(file.Path)
			if !seenFiles[fileName] {
				seenFiles[fileName] = true
				result.SuspiciousFiles = append(result.SuspiciousFiles, file)
			} else {
				result.SuspiciousFiles = append(result.SuspiciousFiles, file)
			}
		}

		result.SuspiciousProcesses = append(localProcesses, vtSuspiciousProcesses...)
	}

	return result, nil
}

func scanProcesses() ([]SuspiciousProcess, error) {
	suspicious := []SuspiciousProcess{}

	suspiciousNames := []string{
		"mimikatz", "psexec", "procdump", "netcat", "nc.exe",
		"keylogger", "backdoor", "trojan", "ransomware",
		"cryptolocker", "wannacry", "petya", "notpetya",
		"miner", "xmrig", "nicehash", "cryptominer",
	}

	suspiciousPaths := []string{
		"\\temp\\", "\\tmp\\", "\\appdata\\local\\temp\\",
		"\\users\\public\\", "\\programdata\\",
	}

	safeProcesses := map[string]bool{
		"svchost.exe":                 true,
		"explorer.exe":                true,
		"chrome.exe":                  true,
		"firefox.exe":                 true,
		"msedge.exe":                  true,
		"dwm.exe":                     true,
		"taskmgr.exe":                 true,
		"code.exe":                    true,
		"discord.exe":                 true,
		"steam.exe":                   true,
		"nvidia":                      true,
		"conhost.exe":                 true,
		"csrss.exe":                   true,
		"winlogon.exe":                true,
		"services.exe":                true,
		"lsass.exe":                   true,
		"system":                      true,
		"registry":                    true,
		"smss.exe":                    true,
		"wininit.exe":                 true,
		"fontdrvhost.exe":             true,
		"sihost.exe":                  true,
		"ctfmon.exe":                  true,
		"runtimebroker.exe":           true,
		"searchindexer.exe":           true,
		"applicationframehost.exe":    true,
		"searchhost.exe":              true,
		"startmenuexperiencehost.exe": true,
		"textinputhost.exe":           true,
		"securityhealthservice.exe":   true,
		"microsoftedgeupdate.exe":     true,
		"wails.exe":                   true,
		"goguard.exe":                 true,
	}

	cmd := exec.Command("tasklist", "/FO", "CSV", "/NH")
	output, err := cmd.Output()
	if err != nil {
		return suspicious, err
	}

	lines := strings.Split(string(output), "\n")
	processes := make(map[int]string)

	for _, line := range lines {
		if line == "" {
			continue
		}

		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			continue
		}

		name := strings.Trim(parts[0], `"`)
		pidStr := strings.Trim(parts[1], `"`)
		pid, _ := strconv.Atoi(pidStr)

		processes[pid] = name
	}

	pathCmd := exec.Command("wmic", "process", "get", "ProcessId,ExecutablePath", "/FORMAT:CSV")
	pathOutput, err := pathCmd.Output()
	if err == nil {
		pathLines := strings.Split(string(pathOutput), "\n")
		for _, line := range pathLines {
			if line == "" || strings.HasPrefix(line, "Node") {
				continue
			}

			parts := strings.Split(line, ",")
			if len(parts) < 2 {
				continue
			}

			pidStr := strings.TrimSpace(parts[1])
			path := strings.TrimSpace(parts[0])

			pid, err := strconv.Atoi(pidStr)
			if err != nil {
				continue
			}

			name, exists := processes[pid]
			if !exists {
				continue
			}

			nameLower := strings.ToLower(name)

			if safeProcesses[nameLower] {
				continue
			}

			isSafe := false
			for safeName := range safeProcesses {
				if strings.Contains(nameLower, safeName) {
					isSafe = true
					break
				}
			}

			if isSafe {
				continue
			}

			for _, suspName := range suspiciousNames {
				if strings.Contains(nameLower, suspName) {
					suspicious = append(suspicious, SuspiciousProcess{
						Name:        name,
						PID:         pid,
						Path:        "N/A",
						Reason:      fmt.Sprintf("Подозрительное имя процесса: %s", suspName),
						DangerLevel: "critical",
						Source:      "local",
					})
					continue
				}
			}

			if path != "" {
				pathLower := strings.ToLower(path)

				for _, suspPath := range suspiciousPaths {
					if strings.Contains(pathLower, suspPath) {
						suspicious = append(suspicious, SuspiciousProcess{
							Name:        name,
							PID:         pid,
							Path:        path,
							Reason:      "Процесс запущен из подозрительной директории (временная папка)",
							DangerLevel: "high",
							Source:      "local",
						})
						break
					}
				}
			}
		}
	}

	return suspicious, nil
}

func getTotalProcessCount() int {
	cmd := exec.Command("tasklist")
	output, err := cmd.Output()
	if err != nil {
		return 0
	}
	return len(strings.Split(string(output), "\n")) - 3
}

func scanFiles() ([]SuspiciousFile, int) {
	suspicious := []SuspiciousFile{}
	scannedCount := 0

	// Подозрительные расширения (исключаем .jar)
	suspiciousExts := map[string]bool{
		".exe": true, ".dll": true, ".bat": true, ".cmd": true,
		".vbs": true, ".ps1": true, ".scr": true, ".com": true,
		".pif": true, ".msi": true,
	}

	// ОПАСНЫЕ директории - только временные и загрузки
	riskDirs := []string{
		os.Getenv("TEMP"),
		os.Getenv("TMP"),
		filepath.Join(os.Getenv("USERPROFILE"), "Downloads"),
		filepath.Join(os.Getenv("APPDATA"), "Local", "Temp"),
		filepath.Join(os.Getenv("USERPROFILE"), "AppData", "Local", "Temp"),
		filepath.Join(os.Getenv("USERPROFILE"), "AppData", "Local"),
	}

	// Системные директории - сканируем ТОЛЬКО файлы с подозрительными именами
	systemDirs := []string{
		"C:\\Windows\\System32",
		"C:\\Windows\\SysWOW64",
		"C:\\Program Files",
		"C:\\Program Files (x86)",
		"C:\\ProgramData",
	}

	// Белый список легитимных программ
	safePatterns := []string{
		"microsoft", "windows", "google", "chrome", "firefox",
		"nvidia", "intel", "amd", "adobe", "steam", "discord",
		"zoom", "skype", "teams", "vscode", "github", "node",
		"python", "java", "dotnet", "wails", "go", "git",
		"oracle", "7-zip", "winrar", "vlc", "notepad++",
		"setup", "install", "uninstall", "update", "updater",
		"microsoft visual c++", "microsoft .net", "directx",
		"realtek", "realtek audio", "crystal", "java runtime",
	}

	// Подозрительные слова в именах файлов (оставлен минимальный набор для совместимости)
	suspiciousNames := []string{
		"crack", "keygen", "injector",
		"hack", "cheat", "bot", "miner", "crypter",
		"ransomware", "trojan", "backdoor", "keylog",
		"exploit", "dropper",
		"bypass", "fud", "obfusc", "packed",
		"shellcode", "reverse", "stealer",
		"keylogger", "spy", "grabber",
	}

	type fileTask struct {
		path      string
		isRiskDir bool
	}

	type fileResult struct {
		file    SuspiciousFile
		scanned bool
	}

	tasks := make(chan fileTask, 10000)
	results := make(chan fileResult, 10000)

	numWorkers := 8
	if gruntime.GOOS == "windows" {
		numWorkers = 12
	}

	var wg sync.WaitGroup
	seenFiles := &sync.Map{}

	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for task := range tasks {
				filePath := task.path
				isRiskDir := task.isRiskDir

				ext := strings.ToLower(filepath.Ext(filePath))
				if !suspiciousExts[ext] {
					continue
				}

				if _, loaded := seenFiles.LoadOrStore(filePath, true); loaded {
					continue
				}

				fileInfo, err := os.Stat(filePath)
				if err != nil {
					continue
				}

				fileName := strings.ToLower(filepath.Base(filePath))
				lowerPath := strings.ToLower(filePath)

				// ИСКЛЮЧЕНИЕ: .jar файлы не считаем вредоносными
				if ext == ".jar" {
					continue
				}

				// ИСКЛЮЧЕНИЕ: доверенные системные директории
				trustedDirs := []string{
					"c:\\windows\\",
					"c:\\program files\\",
					"c:\\program files (x86)\\",
				}
				for _, trustedDir := range trustedDirs {
					if strings.HasPrefix(lowerPath, trustedDir) {
						// В системных папках сканируем ТОЛЬКО файлы с подозрительными именами
						hasSuspiciousName := false
						for _, suspName := range suspiciousNames {
							if strings.Contains(fileName, suspName) {
								hasSuspiciousName = true
								break
							}
						}
						if !hasSuspiciousName {
							continue
						}
						// Если есть подозрительное имя - проверяем дальше
						break
					}
				}

				// В рискованных папках проверяем все файлы с подозрительными расширениями
				// В системных папках - ТОЛЬКО файлы с подозрительными именами
				if !isRiskDir {
					hasSuspiciousName := false
					for _, suspName := range suspiciousNames {
						if strings.Contains(fileName, suspName) {
							hasSuspiciousName = true
							break
						}
					}
					if !hasSuspiciousName {
						continue
					}
				}

				// Белый список легитимных программ
				isSafe := false
				for _, pattern := range safePatterns {
					if strings.Contains(fileName, pattern) {
						isSafe = true
						break
					}
				}
				if isSafe {
					continue
				}

				// ИСКЛЮЧЕНИЕ: слишком маленькие exe (< 10KB) - скорее всего не вредоносные
				if ext == ".exe" && fileInfo.Size() < 10*1024 {
					continue
				}

				// ИСКЛЮЧЕНИЕ: установочные файлы в Downloads
				if isRiskDir && (ext == ".exe" || ext == ".msi") {
					installerNames := []string{"setup", "install", "uninstall", "update", "updater"}
					isInstaller := false
					for _, instName := range installerNames {
						if strings.Contains(fileName, instName) {
							isInstaller = true
							break
						}
					}
					if isInstaller {
						continue
					}
				}

				entropy := calculateFileEntropy(filePath)

				level := "medium"
				reason := ""

				// В рискованных папках - более строгая логика
				if isRiskDir {
					// Повышенный порог энтропии: 8.0 вместо 7.9
					if entropy > 8.0 && ext == ".exe" {
						level = "critical"
						reason = fmt.Sprintf("Очень высокая энтропия (%.2f) - вероятно упакованный вредонос", entropy)
					} else if ext == ".exe" && fileInfo.Size() < 100*1024 {
						level = "high"
						reason = fmt.Sprintf("Маленький exe-файл (<100KB) во временной директории")
					} else if ext == ".bat" || ext == ".cmd" || ext == ".vbs" || ext == ".ps1" {
						level = "high"
						reason = fmt.Sprintf("Скрипт (%s) во временной директории", ext)
					} else if ext == ".dll" && fileInfo.Size() < 50*1024 {
						level = "medium"
						reason = fmt.Sprintf("Маленькая DLL (<50KB) во временной директории")
					} else {
						// Для остальных файлов в рискованных папках - только если есть подозрительное имя
						hasSuspiciousName := false
						for _, suspName := range suspiciousNames {
							if strings.Contains(fileName, suspName) {
								hasSuspiciousName = true
								level = "high"
								reason = fmt.Sprintf("Подозрительное имя файла во временной директории")
								break
							}
						}
						if !hasSuspiciousName {
							continue
						}
					}
				} else {
					// В системных папках - только критические угрозы
					hasSuspiciousName := false
					for _, suspName := range suspiciousNames {
						if strings.Contains(fileName, suspName) {
							hasSuspiciousName = true
							level = "critical"
							reason = fmt.Sprintf("Подозрительное имя файла в системной директории: %s", suspName)
							break
						}
					}
					if !hasSuspiciousName {
						continue
					}
				}

				// Дополнительная проверка на подозрительные имена (приоритет)
				for _, suspName := range suspiciousNames {
					if strings.Contains(fileName, suspName) {
						level = "critical"
						reason = fmt.Sprintf("Имя файла содержит '%s'", suspName)
						break
					}
				}

				results <- fileResult{
					file: SuspiciousFile{
						Path:        filePath,
						Reason:      reason,
						Size:        fileInfo.Size(),
						Entropy:     entropy,
						DangerLevel: level,
						Source:      "local",
					},
					scanned: true,
				}
			}
		}(w)
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	go func() {
		defer close(tasks)

		// Сначала сканируем рискованные директории
		for _, dir := range riskDirs {
			if dir == "" {
				continue
			}
			_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if d.IsDir() {
					return nil
				}
				tasks <- fileTask{path: path, isRiskDir: true}
				scannedCount++
				return nil
			})
		}

		// Затем сканируем системные директории (только подозрительные имена)
		for _, dir := range systemDirs {
			_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if d.IsDir() {
					return nil
				}
				tasks <- fileTask{path: path, isRiskDir: false}
				scannedCount++
				return nil
			})
		}
	}()

	for result := range results {
		if result.scanned {
			suspicious = append(suspicious, result.file)
		}
	}

	return suspicious, scannedCount
}

func getLogicalDrives() []string {
	var drives []string

	if gruntime.GOOS == "windows" {
		for _, drive := range "ABCDEFGHIJKLMNOPQRSTUVWXYZ" {
			drivePath := fmt.Sprintf("%c:\\", drive)
			_, err := os.Stat(drivePath)
			if err == nil {
				drives = append(drives, drivePath)
			}
		}
	} else {
		drives = []string{"/"}
	}

	return drives
}

func calculateFileEntropy(filePath string) float64 {
	file, err := os.Open(filePath)
	if err != nil {
		return 0.0
	}
	defer file.Close()

	data := make([]byte, maxReadSize)
	n, err := file.Read(data)
	if err != nil && err != io.EOF {
		return 0.0
	}

	data = data[:n]

	if len(data) == 0 {
		return 0.0
	}

	freq := make(map[byte]int)
	for _, b := range data {
		freq[b]++
	}

	var entropy float64
	dataLen := float64(len(data))

	for _, count := range freq {
		if count > 0 {
			p := float64(count) / dataLen
			entropy -= p * math.Log2(p)
		}
	}

	return entropy
}

const maxReadSize = 1024 * 1024 // 1MB

type VTFileReport struct {
	Data struct {
		ID         string `json:"id"`
		Type       string `json:"type"`
		Attributes struct {
			LastAnalysisStats struct {
				Malicious  int `json:"malicious"`
				Suspicious int `json:"suspicious"`
				Reputation int `json:"reputation"`
			} `json:"last_analysis_stats"`
			Reputation int `json:"reputation"`
		} `json:"attributes"`
	} `json:"data"`
}

func checkFilesOnVirusTotal(files []SuspiciousFile, apiKey string) ([]SuspiciousFile, error) {
	vtSuspicious := []SuspiciousFile{}
	client := &http.Client{Timeout: 10 * time.Second}

	for _, file := range files {
		hash, err := calculateSHA256(file.Path)
		if err != nil {
			fmt.Printf("Ошибка вычисления хеша для %s: %v\n", file.Path, err)
			continue
		}

		report, err := getVTReport(hash, apiKey, client)
		if err != nil {
			fmt.Printf("Ошибка получения отчета VT для %s (hash: %s): %v\n", file.Path, hash, err)
			continue
		}

		if report.Data.Attributes.LastAnalysisStats.Malicious > 0 {
			vtSuspicious = append(vtSuspicious, SuspiciousFile{
				Path:        file.Path,
				Reason:      fmt.Sprintf("Файл обнаружен как вредоносный (%d сканеров)", report.Data.Attributes.LastAnalysisStats.Malicious),
				Size:        file.Size,
				Entropy:     file.Entropy,
				DangerLevel: "critical",
				Source:      "vt",
			})
		} else if report.Data.Attributes.LastAnalysisStats.Suspicious > 0 {
			vtSuspicious = append(vtSuspicious, SuspiciousFile{
				Path:        file.Path,
				Reason:      fmt.Sprintf("Файл обнаружен как подозрительный (%d сканеров)", report.Data.Attributes.LastAnalysisStats.Suspicious),
				Size:        file.Size,
				Entropy:     file.Entropy,
				DangerLevel: "high",
				Source:      "vt",
			})
		}
	}
	return vtSuspicious, nil
}

func checkProcessesOnVirusTotal(processes []SuspiciousProcess, apiKey string) ([]SuspiciousProcess, error) {
	vtSuspicious := []SuspiciousProcess{}
	client := &http.Client{Timeout: 10 * time.Second}

	for _, proc := range processes {
		if proc.Path == "N/A" || proc.Path == "" {
			continue
		}

		hash, err := calculateSHA256(proc.Path)
		if err != nil {
			fmt.Printf("Ошибка вычисления хеша для %s (PID: %d): %v\n", proc.Name, proc.PID, err)
			continue
		}

		report, err := getVTReport(hash, apiKey, client)
		if err != nil {
			fmt.Printf("Ошибка получения отчета VT для %s (PID: %d, hash: %s): %v\n", proc.Name, proc.PID, hash, err)
			continue
		}

		if report.Data.Attributes.LastAnalysisStats.Malicious > 0 {
			vtSuspicious = append(vtSuspicious, SuspiciousProcess{
				Name:        proc.Name,
				PID:         proc.PID,
				Path:        proc.Path,
				Reason:      fmt.Sprintf("Исполняемый файл обнаружен как вредоносный (%d сканеров)", report.Data.Attributes.LastAnalysisStats.Malicious),
				DangerLevel: "critical",
				Source:      "vt",
			})
		} else if report.Data.Attributes.LastAnalysisStats.Suspicious > 0 {
			vtSuspicious = append(vtSuspicious, SuspiciousProcess{
				Name:        proc.Name,
				PID:         proc.PID,
				Path:        proc.Path,
				Reason:      fmt.Sprintf("Исполняемый файл обнаружен как подозрительный (%d сканеров)", report.Data.Attributes.LastAnalysisStats.Suspicious),
				DangerLevel: "high",
				Source:      "vt",
			})
		}
	}
	return vtSuspicious, nil
}

func getVTReport(fileHash, apiKey string, client *http.Client) (*VTFileReport, error) {
	time.Sleep(1 * time.Second) // Минимальная задержка для rate limit

	reqURL := fmt.Sprintf("https://www.virustotal.com/api/v3/files/%s", fileHash)
	req, err := http.NewRequest("GET", reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("x-apikey", apiKey)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		var vtErr struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&vtErr); err == nil {
			return nil, fmt.Errorf("VirusTotal API error: %s - %s", vtErr.Error.Code, vtErr.Error.Message)
		}
		return nil, fmt.Errorf("VirusTotal API request failed with status: %d", resp.StatusCode)
	}

	var report VTFileReport
	if err := json.NewDecoder(resp.Body).Decode(&report); err != nil {
		return nil, err
	}
	return &report, nil
}

func calculateSHA256(filePath string) (string, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", err
	}

	return fmt.Sprintf("%x", hasher.Sum(nil)), nil
}
