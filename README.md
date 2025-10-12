# README

# GoGuard

Desktop application for web server log analysis. Detects SQLi, XSS, Path Traversal attacks using regex patterns and AI recommendations through OpenRouter API.

**Key Features:**
- Standalone executable (no server/browser required)
- AI-powered security recommendations  
- PDF report generation
- Color-coded threat levels
- Cross-platform support

Download the executable or build from source.

## Live Development

To run in live development mode, run `wails dev` in the project directory. This will run a Vite development
server that will provide very fast hot reload of your frontend changes. If you want to develop in a browser
and have access to your Go methods, there is also a dev server that runs on http://localhost:34115. Connect
to this in your browser, and you can call your Go code from devtools.

## Building

To build a redistributable, production mode package, use `wails build`.
