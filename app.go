package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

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

// ===== АНАЛИЗ ЛОГОВ =====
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
	s = strings.ReplaceAll(s, "<", "<")
	s = strings.ReplaceAll(s, ">", ">")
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

// ===== АНАЛИЗ СИСТЕМЫ =====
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
	Source      string `json:"source"` // "local" или "vt"
}

type SuspiciousFile struct {
	Path        string `json:"path"`
	Reason      string `json:"reason"`
	Size        int64  `json:"size"`
	DangerLevel string `json:"dangerLevel"`
	Source      string `json:"source"` // "local" или "vt"
}

// Метод для запуска сканирования системы с API-ключом для VT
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

	// Создаем map для отслеживания уникальных файлов по имени (без пути)
	// Ключ - имя файла (например, "DeadCode Launcher Setup 1.0.7.exe")
	seenFiles := make(map[string]bool)

	// Добавляем локальные результаты
	for _, file := range localFiles {
		fileName := filepath.Base(file.Path)
		if !seenFiles[fileName] {
			// Если файл с таким именем еще не встречался, добавляем его
			seenFiles[fileName] = true
			file.Source = "local" // Отметим, что это локальный анализ
			result.SuspiciousFiles = append(result.SuspiciousFiles, file)
		}
	}

	// Теперь проверяем через VirusTotal, если ключ предоставлен
	if vtApiKey != "" {
		vtSuspiciousProcesses, err := checkProcessesOnVirusTotal(localProcesses, vtApiKey)
		if err != nil {
			fmt.Printf("Ошибка проверки процессов через VT: %v\n", err)
		}
		vtSuspiciousFiles, err := checkFilesOnVirusTotal(localFiles, vtApiKey)
		if err != nil {
			fmt.Printf("Ошибка проверки файлов через VT: %v\n", err)
		}

		// Добавляем результаты VT
		for _, file := range vtSuspiciousFiles {
			fileName := filepath.Base(file.Path)
			// Проверяем, был ли уже добавлен файл с таким именем
			if !seenFiles[fileName] {
				// Если нет, добавляем как новый
				seenFiles[fileName] = true
				file.Source = "vt" // Отметим, что это анализ VT
				result.SuspiciousFiles = append(result.SuspiciousFiles, file)
			} else {
				// Если да, значит, мы уже добавили его как локальный
				// Но теперь мы знаем, что он также помечен VT как опасный
				// Мы можем обновить существующую запись, если нужно, или оставить как есть
				// В данном случае, мы просто добавим его как новую запись с source="vt", чтобы показать оба анализа
				// Чтобы избежать дубликатов, можно было бы объединить, но ты хочешь видеть оба источника
				// Поэтому добавим как отдельную запись
				file.Source = "vt"
				result.SuspiciousFiles = append(result.SuspiciousFiles, file)
			}
		}

		// Для процессов тоже можно сделать аналогично, но обычно они уникальны по PID
		result.SuspiciousProcesses = append(localProcesses, vtSuspiciousProcesses...)
	} else {
		// Если API-ключ VT не предоставлен, возвращаем только локальные результаты
		// (уже добавлены выше)
	}

	return result, nil
}

func scanProcesses() ([]SuspiciousProcess, error) {
	suspicious := []SuspiciousProcess{}
	suspiciousNames := []string{
		"mimikatz", "psexec", "procdump", "netcat", "nc.exe",
		"keylogger", "backdoor", "trojan", "ransomware",
		"cryptolocker", "wannacry", "petya", "notpetya",
	}
	suspiciousPaths := []string{
		"\\temp\\", "\\tmp\\", "\\appdata\\local\\temp\\",
		"\\users\\public\\", "\\programdata\\",
	}
	cmd := exec.Command("tasklist", "/FO", "CSV", "/NH")
	output, err := cmd.Output()
	if err != nil {
		return suspicious, err
	}
	lines := strings.Split(string(output), "\n")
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
		nameLower := strings.ToLower(name)
		for _, suspName := range suspiciousNames {
			if strings.Contains(nameLower, suspName) {
				suspicious = append(suspicious, SuspiciousProcess{
					Name:        name,
					PID:         pid,
					Path:        "N/A",
					Reason:      fmt.Sprintf("Подозрительное имя процесса: %s", suspName),
					DangerLevel: "critical",
					Source:      "local", // Локальный анализ
				})
				break
			}
		}
		pathCmd := exec.Command("wmic", "process", "where", fmt.Sprintf("ProcessId=%d", pid), "get", "ExecutablePath", "/format:list")
		pathOutput, err := pathCmd.Output()
		if err == nil {
			pathStr := string(pathOutput)
			if strings.Contains(pathStr, "ExecutablePath=") {
				pathParts := strings.Split(pathStr, "=")
				if len(pathParts) > 1 {
					path := strings.TrimSpace(pathParts[1])
					pathLower := strings.ToLower(path)
					for _, suspPath := range suspiciousPaths {
						if strings.Contains(pathLower, suspPath) {
							suspicious = append(suspicious, SuspiciousProcess{
								Name:        name,
								PID:         pid,
								Path:        path,
								Reason:      "Процесс запущен из подозрительной директории",
								DangerLevel: "high",
								Source:      "local", // Локальный анализ
							})
							break
						}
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
	suspiciousExts := []string{
		".exe", ".dll", ".bat", ".cmd", ".vbs", ".ps1",
		".scr", ".com", ".pif",
	}
	criticalDirs := []string{
		os.Getenv("TEMP"),
		os.Getenv("TMP"),
		filepath.Join(os.Getenv("USERPROFILE"), "Downloads"),
		filepath.Join(os.Getenv("APPDATA"), "Local", "Temp"),
	}

	// Используем map для отслеживания уже добавленных файлов, чтобы избежать дубликатов
	// Ключ - полный путь к файлу
	seenFiles := make(map[string]bool)

	for _, dir := range criticalDirs {
		if dir == "" {
			continue
		}

		// Проверяем только файлы *непосредственно* в корне подозрительной директории
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}

		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}

			scannedCount++

			filePath := filepath.Join(dir, entry.Name())
			ext := strings.ToLower(filepath.Ext(filePath))

			// Проверяем, подозрительное ли расширение
			isSuspiciousExt := false
			for _, suspExt := range suspiciousExts {
				if ext == suspExt {
					isSuspiciousExt = true
					break
				}
			}

			if !isSuspiciousExt {
				continue
			}

			// Проверяем, не добавляли ли мы уже этот файл
			if seenFiles[filePath] {
				continue
			}

			// Помечаем файл как "увиденный"
			seenFiles[filePath] = true

			// Получаем информацию о файле для размера
			fileInfo, err := os.Stat(filePath)
			if err != nil {
				continue
			}

			// Уровень опасности и причина
			level := "high"
			reason := fmt.Sprintf("Исполняемый файл (%s) во временной директории: %s", ext, filepath.Base(dir))
			if ext == ".exe" && fileInfo.Size() < 50*1024 {
				level = "medium"
				reason = fmt.Sprintf("Подозрительно маленький исполняемый файл (.exe < 50KB) во временной директории: %s", filepath.Base(dir))
			} else if ext == ".dll" {
				level = "high"
				reason = fmt.Sprintf("Библиотека (.dll) во временной директории: %s", filepath.Base(dir))
			}

			suspicious = append(suspicious, SuspiciousFile{
				Path:        filePath,
				Reason:      reason,
				Size:        fileInfo.Size(),
				DangerLevel: level,
				Source:      "local", // Локальный анализ
			})
		}
	}

	return suspicious, scannedCount
}

// --- НОВЫЕ ФУНКЦИИ ДЛЯ ПРОВЕРКИ ЧЕРЕЗ VIRUSTOTAL ---

// VTFileReport - структура для ответа от VT при проверке файла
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

// checkFilesOnVirusTotal: Проверяет список файлов через VT API
func checkFilesOnVirusTotal(files []SuspiciousFile, apiKey string) ([]SuspiciousFile, error) {
	vtSuspicious := []SuspiciousFile{}
	client := &http.Client{Timeout: 10 * time.Second}

	for _, file := range files {
		// Вычисляем SHA256 хеш файла
		hash, err := calculateSHA256(file.Path)
		if err != nil {
			fmt.Printf("Ошибка вычисления хеша для %s: %v\n", file.Path, err)
			continue
		}

		// Проверяем через VT API
		report, err := getVTReport(hash, apiKey, client)
		if err != nil {
			fmt.Printf("Ошибка получения отчета VT для %s (hash: %s): %v\n", file.Path, hash, err)
			continue
		}

		// Анализируем отчет VT
		if report.Data.Attributes.LastAnalysisStats.Malicious > 0 {
			vtSuspicious = append(vtSuspicious, SuspiciousFile{
				Path:        file.Path,
				Reason:      fmt.Sprintf("Файл обнаружен как вредоносный (%d сканеров)", report.Data.Attributes.LastAnalysisStats.Malicious),
				Size:        file.Size,
				DangerLevel: "critical",
				Source:      "vt", // Источник - VirusTotal
			})
		} else if report.Data.Attributes.LastAnalysisStats.Suspicious > 0 {
			vtSuspicious = append(vtSuspicious, SuspiciousFile{
				Path:        file.Path,
				Reason:      fmt.Sprintf("Файл обнаружен как подозрительный (%d сканеров)", report.Data.Attributes.LastAnalysisStats.Suspicious),
				Size:        file.Size,
				DangerLevel: "high",
				Source:      "vt", // Источник - VirusTotal
			})
		}
	}
	return vtSuspicious, nil
}

// checkProcessesOnVirusTotal: Проверяет список процессов через VT API
func checkProcessesOnVirusTotal(processes []SuspiciousProcess, apiKey string) ([]SuspiciousProcess, error) {
	vtSuspicious := []SuspiciousProcess{}
	client := &http.Client{Timeout: 10 * time.Second}

	for _, proc := range processes {
		if proc.Path == "N/A" || proc.Path == "" {
			continue
		}

		// Вычисляем SHA256 хеш исполняемого файла процесса
		hash, err := calculateSHA256(proc.Path)
		if err != nil {
			fmt.Printf("Ошибка вычисления хеша для %s (PID: %d): %v\n", proc.Name, proc.PID, err)
			continue
		}

		// Проверяем через VT API
		report, err := getVTReport(hash, apiKey, client)
		if err != nil {
			fmt.Printf("Ошибка получения отчета VT для %s (PID: %d, hash: %s): %v\n", proc.Name, proc.PID, hash, err)
			continue
		}

		// Анализируем отчет VT
		if report.Data.Attributes.LastAnalysisStats.Malicious > 0 {
			vtSuspicious = append(vtSuspicious, SuspiciousProcess{
				Name:        proc.Name,
				PID:         proc.PID,
				Path:        proc.Path,
				Reason:      fmt.Sprintf("Исполняемый файл обнаружен как вредоносный (%d сканеров)", report.Data.Attributes.LastAnalysisStats.Malicious),
				DangerLevel: "critical",
				Source:      "vt", // Источник - VirusTotal
			})
		} else if report.Data.Attributes.LastAnalysisStats.Suspicious > 0 {
			vtSuspicious = append(vtSuspicious, SuspiciousProcess{
				Name:        proc.Name,
				PID:         proc.PID,
				Path:        proc.Path,
				Reason:      fmt.Sprintf("Исполняемый файл обнаружен как подозрительный (%d сканеров)", report.Data.Attributes.LastAnalysisStats.Suspicious),
				DangerLevel: "high",
				Source:      "vt", // Источник - VirusTotal
			})
		}
	}
	return vtSuspicious, nil
}

// getVTReport: Выполняет запрос к VT API для получения отчета по хешу
func getVTReport(fileHash, apiKey string, client *http.Client) (*VTFileReport, error) {
	// Спим перед запросом, чтобы не превысить лимит (Free API: 4 req/min)
	time.Sleep(15 * time.Second)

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

// calculateSHA256: Вычисляет SHA256 хеш файла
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
