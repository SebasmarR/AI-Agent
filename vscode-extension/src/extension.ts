// Extensión de VS Code: chat participant "@apisec".
//
// Recibe el mensaje del usuario en el chat, lo envía al servidor local (server.py,
// que envuelve el grafo de LangGraph) y muestra la respuesta en el panel de chat.
//
// Comandos:
//   /sast  -> análisis estático (no toca la API).
//   /dast  -> análisis completo; pide la URL de la API ya desplegada (HITL).
//   (sin comando) -> el router del agente decide.

import * as vscode from 'vscode';

interface AnalyzeResponse {
  answer: string;
  intent: string;
  run_dir: string;
  timings: Record<string, number>;
  needs_api_url: boolean;
}

// Lee la URL del servidor desde la configuración de la extensión.
function serverUrl(): string {
  return vscode.workspace
    .getConfiguration('apisec')
    .get<string>('serverUrl', 'http://127.0.0.1:8000');
}

// Carpeta del workspace abierto (se usa como project_path para el SAST).
function workspacePath(): string {
  const folders = vscode.workspace.workspaceFolders;
  return folders && folders.length > 0 ? folders[0].uri.fsPath : '';
}

// Llama al endpoint /analyze del servidor Python.
async function callAgent(body: Record<string, unknown>): Promise<AnalyzeResponse> {
  const response = await fetch(`${serverUrl()}/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    throw new Error(`El servidor respondió ${response.status}`);
  }
  return (await response.json()) as AnalyzeResponse;
}

const handler: vscode.ChatRequestHandler = async (
  request: vscode.ChatRequest,
  _context: vscode.ChatContext,
  stream: vscode.ChatResponseStream,
  _token: vscode.CancellationToken
) => {
  const command = request.command ?? '';
  const project = workspacePath();

  // Para el DAST necesitamos la URL de la API que el desarrollador ya desplegó.
  // Ese es el Human-in-the-loop: se la pedimos aquí, en el chat.
  let baseUrl = '';
  let openapiPath = '';
  let authorized = false;

  if (command === 'full') {
    stream.progress('Necesito la URL de tu API en ejecución para el análisis dinámico...');
    baseUrl =
      (await vscode.window.showInputBox({
        prompt: 'URL base de tu API desplegada (ej: http://127.0.0.1:5000)',
        placeHolder: 'http://127.0.0.1:5000',
        ignoreFocusOut: true,
      })) ?? '';

    if (baseUrl) {
      openapiPath =
        (await vscode.window.showInputBox({
          prompt: 'URL/ruta del OpenAPI (opcional)',
          placeHolder: 'http://127.0.0.1:5000/openapi.json',
          ignoreFocusOut: true,
        })) ?? '';

      const confirm = await vscode.window.showQuickPick(['Sí, ejecutar DAST', 'No'], {
        placeHolder: `¿Autorizas ejecutar Schemathesis y Nuclei contra ${baseUrl}?`,
        ignoreFocusOut: true,
      });
      authorized = confirm === 'Sí, ejecutar DAST';
    }

    else {
      stream.markdown('No se proporcionó URL de la API. Cancelando análisis dinámico.');
    }
  }

  stream.progress('Analizando... (SAST puede tardar un poco)');

  try {
    const result = await callAgent({
      prompt: request.prompt,
      command,
      project_path: project,
      base_url: baseUrl,
      openapi_path: openapiPath,
      authorized,
    });

    stream.markdown(result.answer);

    // Si hubo reportes en disco, ofrecer abrir la carpeta.
    if (result.run_dir) {
      stream.markdown(`\n\n_Reportes JSON guardados en:_ \`${result.run_dir}\``);
    }
    if (result.timings && Object.keys(result.timings).length > 0) {
      const t = Object.entries(result.timings)
        .map(([k, v]) => `${k}: ${v}s`)
        .join(' · ');
      stream.markdown(`\n\n_Tiempos:_ ${t}`);
    }
  } catch (err) {
    stream.markdown(
      `No pude contactar al servidor del agente en \`${serverUrl()}\`.\n\n` +
        'Asegúrate de haberlo arrancado con:\n\n' +
        '```powershell\n.\\venv\\Scripts\\python.exe -m uvicorn server:app --port 8000\n```\n\n' +
        `Detalle: ${err instanceof Error ? err.message : String(err)}`
    );
  }
};

export function activate(context: vscode.ExtensionContext) {
  const participant = vscode.chat.createChatParticipant('rsagent.agent', handler);
  context.subscriptions.push(participant);
}

export function deactivate() {}
