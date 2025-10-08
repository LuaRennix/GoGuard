package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
)

type Threat struct {
	Type        string
	Line        string
	Description string
}

type Report struct {
	TotalLines    int
	Threats       []Threat
	ErrorCount    map[string]int
	AIAnalysis    string
	HasAIAnalysis bool
}

var (
	sqlRegexps = compileRegexps([]string{
		`(?i)'.*?\s+(OR|AND)\s+.*?=.*?`,
		// Классические паттерны с кавычками и OR/AND
		`(?i)'[^']*'\s+(OR|AND)\s+`,
		// Простые комментарии
		`(?i)'.*?--`,
		// Сравнения вида '1'='1, 1=1, "a"="a"
		`(?i)\b(OR|AND)\s+[^&\s]*['"][^'"]*['"]\s*=\s*['"][^'"]*['"]`,
		// UNION
		`(?i)\bUNION\s+(ALL\s+)?SELECT\b`,
		// Time-based
		`(?i)\b(WAITFOR\s+DELAY|SLEEP|BENCHMARK)\b`,
		// Destructive
		`(?i)\b(DROP|CREATE|ALTER|INSERT|UPDATE|DELETE)\s+(TABLE|DATABASE|USER)\b`,
		// DB enumeration
		`(?i)(information_schema|sys\.objects|pg_catalog)\b.*?FROM\b`,
		// XP_CMDSHELL и EXEC
		`(?i)\bxp_cmdshell\s*\(|\bexec\s+\w+`,
	})

	xssPatterns = []string{
		"<script",
		"javascript:",
		"onerror=",
		"onload=",
		"<iframe",
		"eval(",
		"document.cookie",
		"alert(",
		"onmouseover=",
		"onclick=",
		"onfocus=",
		"vbscript:",
	}

	pathTraversalRegexps = compileRegexps([]string{
		`\.\./`,
		`\.\.\\`,
		`%2e%2e/`,
		`%2e%2e\\`,
		`(?i)(etc/passwd|win\.ini|boot\.ini|system32|WEB-INF/web\.xml)`,
		`file:///`,
	})

	scannerRegexps = compileRegexps([]string{
		`(?i)(sqlmap|nmap|nikto|burp|metasploit|acunetix|nessus|zaproxy|owasp zap|wpscan|masscan|dirbuster|gobuster|feroxbuster|wfuzz)`,
	})

	commandInjectionRegexps = compileRegexps([]string{
		`[;|&` + "`" + `]\s*\b(ls|dir|cat|type|whoami|id|uname|ifconfig|ipconfig|pwd|echo)\b`,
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

func main() {
	http.HandleFunc("/", indexHandler)
	http.HandleFunc("/analyze", analyzeHandler)

	port := os.Getenv("PORT")
	if port == "" {
		port = "10000"
	}

	fmt.Printf("🚀 GoGuard запущен на http://localhost:%s\n", port)
	http.ListenAndServe(":"+port, nil)
}

func indexHandler(w http.ResponseWriter, r *http.Request) {
	tmpl := template.Must(template.ParseFiles("templates/index.html"))
	tmpl.Execute(w, nil)
}

func analyzeHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	file, header, err := r.FormFile("logfile")
	if err != nil {
		// Показываем красивую ошибку
		tmpl := template.Must(template.ParseFiles("templates/error.html"))
		tmpl.Execute(w, struct{ Message string }{
			Message: "Не удалось загрузить файл. Пожалуйста, попробуйте снова.",
		})
		return
	}
	defer file.Close()

	filename := strings.ToLower(header.Filename)
	if !strings.HasSuffix(filename, ".txt") && !strings.HasSuffix(filename, ".json") {
		tmpl := template.Must(template.ParseFiles("templates/error.html"))
		tmpl.Execute(w, struct{ Message string }{
			Message: "Разрешена загрузка только файлов с расширением .txt или .json",
		})
		return
	}

	apiKey := r.FormValue("api_key")
	report := analyzeLog(file)

	if apiKey != "" && len(report.Threats) > 0 {
		report.AIAnalysis = getAIAnalysis(apiKey, report.Threats)
		report.HasAIAnalysis = true
	}

	tmpl := template.Must(template.ParseFiles("templates/recommend.html"))
	tmpl.Execute(w, report)
}
func isWebLog(line string) bool {
	return strings.Contains(line, "GET /") ||
		strings.Contains(line, "POST /") ||
		strings.Contains(line, "HTTP/1.") ||
		strings.Contains(line, " 200 ") ||
		strings.Contains(line, " 404 ") ||
		strings.Contains(line, " 500 ")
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
					Line:        truncate(originalLine, 150),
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
					Line:        truncate(originalLine, 150),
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

		// Только для веб-логов анализируем контент-атаки
		if isWeb {
			// SQL Injection
			sqlDetected := false
			for _, re := range sqlRegexps {
				if re.MatchString(decodedLine) {
					report.Threats = append(report.Threats, Threat{
						Type:        "SQL Injection",
						Line:        truncate(originalLine, 150),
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
						Line:        truncate(originalLine, 150),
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
						Line:        truncate(originalLine, 150),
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
		"model": "google/gemma-3n-e4b-it",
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

