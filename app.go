package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"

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
	Line        string `json:"line"` // Теперь это очищенная строка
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

// Функция для экранирования HTML-символов
func escapeHTML(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;") // Заменяем & первым, чтобы не испортить другие замены
	s = strings.ReplaceAll(s, "<", "<")     // ИСПРАВЛЕНО: < -> <
	s = strings.ReplaceAll(s, ">", ">")     // ИСПРАВЛЕНО: > -> >
	s = strings.ReplaceAll(s, `"`, "&quot;")
	s = strings.ReplaceAll(s, "'", "&#39;")
	return s
}

// Функция для замены потенциально опасных паттернов в строке
// Цель: избежать внутренней реакции Wails/WebView на строки вроде "alert(1)"
func sanitizeLine(line string) string {
	// Заменяем различные паттерны XSS на нейтральные строки
	// Это грубая замена, но эффективная для предотвращения внутреннего срабатывания
	re := regexp.MustCompile(`(?i)(alert|eval|prompt|confirm)\s*\(`)
	return re.ReplaceAllString(line, "[JS_FUNC]($1)")
	// $1 не сработает с ReplaceAllString, используем ReplaceAllStringFunc для захвата аргумента
	// Но простая замена тоже может сработать
	// Более точная замена:
	// re := regexp.MustCompile(`(?i)(alert|eval|prompt|confirm)\s*\(([^)]*)\)`)
	// return re.ReplaceAllString(line, "[JS_FUNC:$1($2)]") // Это может быть более информативно, но тоже может сработать
	// Попробуем самый простой и надёжный способ - заменить на нейтральную строку
	line = strings.ReplaceAll(line, "alert(1)", "[XSS_PAYLOAD_ALERT1]")
	line = strings.ReplaceAll(line, "alert ( 1 )", "[XSS_PAYLOAD_ALERT1]")
	line = strings.ReplaceAll(line, "alert (1)", "[XSS_PAYLOAD_ALERT1]")
	line = strings.ReplaceAll(line, "alert( 1 )", "[XSS_PAYLOAD_ALERT1]")
	// Можно добавить другие варианты
	line = strings.ReplaceAll(line, "eval(", "[JS_EVAL]")
	line = strings.ReplaceAll(line, "prompt(", "[JS_PROMPT]")
	line = strings.ReplaceAll(line, "confirm(", "[JS_CONFIRM]")
	// Или просто заменить всё подряд
	// line = regexp.MustCompile(`(?i)(alert|eval|prompt|confirm)\s*\(`).ReplaceAllString(line, "[JS_FUNC]")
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
					Line:        truncate(escapeHTML(sanitizeLine(originalLine)), 150), // Сначала очищаем, потом экранируем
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
					Line:        truncate(escapeHTML(sanitizeLine(originalLine)), 150), // Сначала очищаем, потом экранируем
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
						Line:        truncate(escapeHTML(sanitizeLine(originalLine)), 150), // Сначала очищаем, потом экранируем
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
						Line:        truncate(escapeHTML(sanitizeLine(originalLine)), 150), // Сначала очищаем, потом экранируем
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
						Line:        truncate(escapeHTML(sanitizeLine(originalLine)), 150), // Сначала очищаем, потом экранируем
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

	// ИСПРАВЛЕНО: Убран пробел в конце URL
	apiURL := "https://openrouter.ai/api/v1/chat/completions"
	// ПОПРОБУЕМ ДРУГУЮ МОДЕЛЬ
	// Попробуйте другую, возможно бесплатную, модель
	modelName := "qwen/qwen3-4b:free" // Или другая бесплатная модель из списка OpenRouter// ИСПРАВЛЕНО: Используем другую модель

	reqBody := map[string]interface{}{
		"model": modelName, // ИСПОЛЬЗУЕМ ПЕРЕМЕННУЮ
		"messages": []map[string]string{
			{"role": "user", "content": prompt},
		},
	}

	// ИСПРАВЛЕНО: Проверяем ошибку от json.Marshal
	data, err := json.Marshal(reqBody)
	if err != nil {
		return "Ошибка при подготовке запроса к ИИ: " + err.Error()
	}

	// ИСПРАВЛЕНО: Проверяем ошибку от http.NewRequest
	req, err := http.NewRequest("POST", apiURL, bytes.NewBuffer(data))
	if err != nil {
		return "Ошибка при создании запроса к ИИ: " + err.Error()
	}

	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{}
	resp, err := client.Do(req)
	// ИСПРАВЛЕНО: Проверяем ошибку от client.Do
	if err != nil {
		return "Ошибка подключения к ИИ: " + err.Error()
	}
	defer resp.Body.Close()

	// ИСПРАВЛЕНО: Выводим статус-код для отладки (временно, можно убрать потом)
	// fmt.Printf("DEBUG: OpenRouter response status code: %d\n", resp.StatusCode)

	if resp.StatusCode != 200 {
		// ПОЛЕЗНО: Возвращаем код состояния и возможно тело ошибки
		errorBody, _ := io.ReadAll(resp.Body) // Читаем тело ошибки для деталей (игнорируем ошибку чтения)
		return fmt.Sprintf("Ошибка ИИ (код %d). Проверьте API-ключ. Детали: %s", resp.StatusCode, string(errorBody))
	}

	var res struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}

	// ИСПРАВЛЕНО: Проверяем ошибку от json.NewDecoder.Decode
	decoder := json.NewDecoder(resp.Body)
	if err := decoder.Decode(&res); err != nil {
		return "Ошибка при чтении ответа от ИИ: " + err.Error()
	}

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
