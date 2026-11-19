// Extensión de VS Code: chat participant "@rsagent".
//
// Recibe el mensaje del usuario en el chat, lo envía al servidor local (server.py,
// que envuelve el grafo de LangGraph) y muestra la respuesta en el panel de chat.
//
// Comandos:
//   /sast  -> análisis estático (no toca la API).
//   /full  -> análisis completo; pide la URL de la API ya desplegada (HITL).
//   (sin comando) -> el router del agente decide.

import * as vscode from 'vscode';

interface Fix {
  id: number;
  vulnerability: string;
  severity: string;
  owasp: string;
  how_to_fix: string;
  file: string;            
  line: string;          
  current_code: string;    
  suggested_code: string;  
}

interface AnalyzeResponse {
  answer: string;
  intent: string;
  run_dir: string;
  timings: Record<string, number>;
  needs_api_url: boolean;
  fixes: Fix[];       // cambios estructurados (para aplicar con do/undo)
  fixes_md: string;   // guía de remediación en Markdown (queda en fixes.md)
}

// ---------------------------------------------------------------------------
// Estado de la sesión de cambios aplicados (para el flujo tipo Copilot)
// ---------------------------------------------------------------------------
// Snapshot del contenido ORIGINAL (en disco) de cada archivo tocado, para que el
// QuickDiffProvider pinte el gutter verde/rojo comparando contra este original.
const originalSnapshots = new Map<string, string>();   // uri.toString() -> texto
// Lista de archivos tocados en el último "Aplicar", para navegar entre ellos.
let touchedFiles: vscode.Uri[] = [];
let currentFileIndex = 0;
// SourceControl + provider (se crean una vez en activate).
let quickDiffSC: vscode.SourceControl | undefined;

const ORIGINAL_SCHEME = 'apisec-original';
const PROPOSAL_SCHEME = 'apisec-proposal';
const proposalContents = new Map<string, string>();
let proposalFiles: vscode.Uri[] = [];
let proposalFileIndex = 0;
let proposalFixes: Fix[] = [];
let proposalSessionActive = false;
let proposalSessionFinalized = false;
let inlineFix: { fix: Fix; uri: vscode.Uri; range: vscode.Range; replacement: string } | undefined;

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

function sanitizeForChat(md: string): string {
  if (!md) {
    return md;
  }
  return md
    .replace(/<summary>\s*(?:<b>)?(.*?)(?:<\/b>)?\s*<\/summary>/gis, '\n#### $1\n')
    .replace(/<\/?details[^>]*>/gi, '')
    .replace(/<\/?summary[^>]*>/gi, '')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

// Resuelve la ruta ABSOLUTA de un fix (relativa al workspace) a un Uri.
function resolveFixUri(fix: Fix): vscode.Uri | undefined {
  const root = workspacePath();
  if (!root || !fix.file) {
    return undefined;
  }
  return vscode.Uri.joinPath(vscode.Uri.file(root), ...fix.file.split(/[\\/]/));
}

// Localiza, dentro del documento, el bloque de líneas que corresponde a
// current_code. Compara ignorando indentación y líneas vacías (el LLM casi nunca
// respeta la indentación exacta). Devuelve el rango de esas líneas o undefined.
function computeRange(doc: vscode.TextDocument, fix: Fix): vscode.Range | undefined {
  const current = (fix.current_code ?? '').replace(/\r\n/g, '\n');
  const wanted = current.split('\n').map((l) => l.trim()).filter((l) => l !== '');
  if (wanted.length === 0) {
    return undefined;
  }
  const docLines: string[] = [];
  for (let i = 0; i < doc.lineCount; i++) {
    docLines.push(doc.lineAt(i).text.trim());
  }
  for (let start = 0; start < docLines.length; start++) {
    let di = start;
    let wi = 0;
    let lastMatched = -1;
    while (di < docLines.length && wi < wanted.length) {
      if (docLines[di] === '') { di++; continue; }
      if (docLines[di] === wanted[wi]) { lastMatched = di; di++; wi++; } else { break; }
    }
    if (wi === wanted.length && lastMatched >= 0) {
      return new vscode.Range(start, 0, lastMatched, doc.lineAt(lastMatched).text.length);
    }
  }
  return undefined;
}

// Calcula el texto que reemplazará el rango, conservando la indentación del archivo.
function replacementForFix(doc: vscode.TextDocument, fix: Fix, range: vscode.Range): string {
  const baseIndent = doc.lineAt(range.start.line).text.match(/^\s*/)?.[0] ?? '';
  const suggested = (fix.suggested_code ?? '').replace(/\r\n/g, '\n');
  return suggested
    .split('\n')
    .map((l, i) => (i === 0 ? baseIndent + l.replace(/^\s+/, '') : baseIndent + l))
    .join('\n');
}

// Aplica UN fix dentro de un WorkspaceEdit ya existente.
function stageFixEdit(doc: vscode.TextDocument, fix: Fix, edit: vscode.WorkspaceEdit): boolean {
  const range = computeRange(doc, fix);
  if (!range) {
    return false;
  }
  const reindented = replacementForFix(doc, fix, range);
  edit.replace(doc.uri, range, reindented);
  return true;
}

// Genera una versión en memoria con todos los fixes de un archivo, sin tocarlo.
function buildProposal(doc: vscode.TextDocument, fixes: Fix[]): { text: string; skipped: Fix[] } {
  const replacements: { start: number; end: number; text: string; fix: Fix }[] = [];
  const skipped: Fix[] = [];
  for (const fix of fixes) {
    const range = computeRange(doc, fix);
    if (!range) {
      skipped.push(fix);
      continue;
    }
    replacements.push({
      start: doc.offsetAt(range.start),
      end: doc.offsetAt(range.end),
      text: replacementForFix(doc, fix, range),
      fix,
    });
  }
  replacements.sort((a, b) => b.start - a.start);
  let text = doc.getText();
  for (const replacement of replacements) {
    text = text.slice(0, replacement.start) +
      replacement.text +
      text.slice(replacement.end);
  }
  return { text, skipped };
}

async function prepareProposal(fixes: Fix[]): Promise<{ prepared: number; skipped: Fix[] }> {
  proposalContents.clear();
  proposalFiles = [];
  proposalFileIndex = 0;
  const byFile = new Map<string, { uri: vscode.Uri; fixes: Fix[] }>();
  for (const fix of fixes) {
    const uri = resolveFixUri(fix);
    if (!uri) { continue; }
    const key = uri.toString();
    if (!byFile.has(key)) { byFile.set(key, { uri, fixes: [] }); }
    byFile.get(key)!.fixes.push(fix);
  }

  const skipped: Fix[] = [];
  let prepared = 0;
  for (const { uri, fixes: fileFixes } of byFile.values()) {
    let doc: vscode.TextDocument;
    try {
      doc = await vscode.workspace.openTextDocument(uri);
    } catch {
      skipped.push(...fileFixes);
      continue;
    }
    const proposal = buildProposal(doc, fileFixes);
    skipped.push(...proposal.skipped);
    const appliedInFile = fileFixes.length - proposal.skipped.length;
    if (appliedInFile > 0) {
      proposalContents.set(uri.toString(), proposal.text);
      proposalFiles.push(uri);
      prepared += appliedInFile;
    }
  }
  return { prepared, skipped };
}

function clearIndividualProposal(): void {
  proposalContents.clear();
  proposalFiles = [];
  proposalFileIndex = 0;
}

// Limpia TODO el estado de la sesión de propuesta de una sola vez, para que no
// queden cambios "fantasma" en la lista de pendientes tras aceptar o rechazar.
function clearProposalState(): void {
  proposalContents.clear();
  proposalFiles = [];
  proposalFileIndex = 0;
  proposalFixes = [];
  proposalSessionActive = false;
  proposalSessionFinalized = true;
  inlineFix = undefined;
}

async function closeProposalDiff(): Promise<void> {
  clearIndividualProposal();
  inlineFix = undefined;
  await vscode.commands.executeCommand('workbench.action.closeActiveEditor');
}

async function showProposal(index: number): Promise<void> {
  if (proposalFiles.length === 0) { return; }
  proposalFileIndex = (index + proposalFiles.length) % proposalFiles.length;
  const uri = proposalFiles[proposalFileIndex];
  const proposalUri = uri.with({ scheme: PROPOSAL_SCHEME });
  await vscode.commands.executeCommand(
    'vscode.diff',
    uri,
    proposalUri,
    `${uri.fsPath}: propuesta de cambios (${proposalFileIndex + 1}/${proposalFiles.length})`
  );
}

async function showInlineFix(fix: Fix): Promise<boolean> {
  const uri = resolveFixUri(fix);
  if (!uri) {
    vscode.window.showErrorMessage(`No encontré el archivo ${fix.file}.`);
    return false;
  }
  const doc = await vscode.workspace.openTextDocument(uri);
  const range = computeRange(doc, fix);
  if (!range) {
    vscode.window.showWarningMessage(`No pude ubicar el cambio en ${fix.file}.`);
    return false;
  }
  inlineFix = { fix, uri, range, replacement: replacementForFix(doc, fix, range) };
  const editor = await vscode.window.showTextDocument(doc, { preview: false });
  editor.selection = new vscode.Selection(range.start, range.start);
  editor.revealRange(range, vscode.TextEditorRevealType.InCenter);
  await vscode.commands.executeCommand('editor.action.inlineSuggest.trigger');
  return true;
}

async function showIndividualProposal(fix: Fix): Promise<boolean> {
  const prepared = await prepareProposal([fix]);
  if (prepared.prepared === 0 || proposalFiles.length === 0) {
    vscode.window.showWarningMessage(
      `No pude ubicar el cambio propuesto en ${fix.file}. Revisa la línea ${fix.line || 'indicada'}.`
    );
    return false;
  }
  await showProposal(0);
  vscode.window.showInformationMessage(
    `Vista previa del cambio #${fix.id}: izquierda = actual, derecha = sugerido. ` +
    'El archivo no se modificó.'
  );
  return true;
}

async function chooseInlineFix(): Promise<void> {
  if (proposalFixes.length === 0) {
    vscode.window.showInformationMessage('No hay cambios por revisar.');
    return;
  }
  // Bucle de revisión uno por uno: el usuario elige un cambio, ve su diff y
  // decide aceptarlo (se aplica y guarda) o rechazarlo (se descarta). Sigue
  // hasta que no queden cambios o cierre el selector.
  // eslint-disable-next-line no-constant-condition
  while (proposalFixes.length > 0) {
    const selected = await vscode.window.showQuickPick(
      proposalFixes.map((fix) => ({
        label: `#${fix.id} ${fix.vulnerability}`,
        description: `${fix.file}${fix.line ? `:${fix.line}` : ''}`,
        detail: fix.how_to_fix,
        fix,
      })),
      {
        placeHolder: `Elige un cambio para revisarlo (${proposalFixes.length} pendiente(s)) · Esc para salir`,
        ignoreFocusOut: true,
      }
    );
    if (!selected) {
      return;   // Esc: termina la revisión.
    }
    // Muestra el diff lado a lado del cambio elegido.
    await showIndividualProposal(selected.fix);
    // Pregunta qué hacer con ESE cambio.
    const action = await vscode.window.showQuickPick(
      ['Aceptar este cambio', 'Rechazar este cambio', 'Volver a la lista'],
      {
        placeHolder: `#${selected.fix.id} ${selected.fix.vulnerability}`,
        ignoreFocusOut: true,
      }
    );
    if (action === 'Aceptar este cambio') {
      const ok = await applyOneFix(selected.fix);
      if (ok) {
        await closeProposalDiff();
        vscode.window.showInformationMessage(`Cambio #${selected.fix.id} aplicado y guardado.`);
      }
    } else if (action === 'Rechazar este cambio') {
      proposalFixes = proposalFixes.filter((f) => f.id !== selected.fix.id);
      await closeProposalDiff();
      vscode.window.showInformationMessage(`Cambio #${selected.fix.id} descartado.`);
    }
    // 'Volver a la lista' o Esc: vuelve al selector.
  }
  vscode.window.showInformationMessage('No quedan cambios por revisar.');
}

// Aplica UN solo fix a su archivo y lo guarda. Devuelve true si lo logró.
// Se usa para aceptar un cambio individual mientras se revisa.
async function applyOneFix(fix: Fix): Promise<boolean> {
  const uri = resolveFixUri(fix);
  if (!uri) {
    vscode.window.showErrorMessage(`No encontré el archivo ${fix.file}.`);
    return false;
  }
  let doc: vscode.TextDocument;
  try {
    doc = await vscode.workspace.openTextDocument(uri);
  } catch {
    vscode.window.showErrorMessage(`No pude abrir ${fix.file}.`);
    return false;
  }
  const edit = new vscode.WorkspaceEdit();
  if (!stageFixEdit(doc, fix, edit)) {
    vscode.window.showWarningMessage(
      `No pude ubicar el cambio #${fix.id} en ${fix.file}:${fix.line || '?'}. ` +
      'Revísalo manualmente en fixes.md.'
    );
    return false;
  }
  await vscode.workspace.applyEdit(edit);
  const editor = await vscode.window.showTextDocument(doc, { preview: false });
  const range = computeRange(doc, fix);
  if (range) { editor.revealRange(range, vscode.TextEditorRevealType.InCenter); }
  await doc.save();
  // Quita este fix de la lista de pendientes.
  proposalFixes = proposalFixes.filter((f) => f.id !== fix.id);
  return true;
}

// Aplica TODOS los fixes directamente en los archivos (quedan SIN guardar).
// Antes de tocar nada, guarda el snapshot original para el gutter de diff.
async function applyAllFixes(fixes: Fix[]): Promise<{ applied: number; skipped: Fix[] }> {
  originalSnapshots.clear();
  touchedFiles = [];
  currentFileIndex = 0;

  // Agrupa los fixes por archivo.
  const byFile = new Map<string, { uri: vscode.Uri; fixes: Fix[] }>();
  for (const fx of fixes) {
    const uri = resolveFixUri(fx);
    if (!uri) { continue; }
    const key = uri.toString();
    if (!byFile.has(key)) { byFile.set(key, { uri, fixes: [] }); }
    byFile.get(key)!.fixes.push(fx);
  }

  const skipped: Fix[] = [];
  let applied = 0;

  for (const { uri, fixes: fileFixes } of byFile.values()) {
    let doc: vscode.TextDocument;
    try {
      doc = await vscode.workspace.openTextDocument(uri);
    } catch {
      skipped.push(...fileFixes);
      continue;
    }
    // Snapshot del original (contenido en disco) ANTES de editar.
    originalSnapshots.set(uri.toString(), doc.getText());

    const edit = new vscode.WorkspaceEdit();
    let anyInFile = false;
    for (const fx of fileFixes) {
      if (stageFixEdit(doc, fx, edit)) { anyInFile = true; applied++; } else { skipped.push(fx); }
    }
    if (anyInFile) {
      await vscode.workspace.applyEdit(edit);   // deja el archivo dirty
      touchedFiles.push(uri);
    } else {
      originalSnapshots.delete(uri.toString());
    }
  }
  return { applied, skipped };
}

// Abre un archivo tocado y salta a su primer cambio (abre el peek de diff).
async function showFileWithChanges(index: number): Promise<void> {
  if (touchedFiles.length === 0) { return; }
  currentFileIndex = (index + touchedFiles.length) % touchedFiles.length;
  const uri = touchedFiles[currentFileIndex];
  const doc = await vscode.workspace.openTextDocument(uri);
  await vscode.window.showTextDocument(doc, { preview: false });
  // Salta al primer cambio y abre el inline diff (gutter verde/rojo).
  await vscode.commands.executeCommand('editor.action.dirtydiff.next');
}

// Acepta todos: guarda los archivos tocados.
async function acceptAll(): Promise<number> {
  let saved = 0;
  for (const uri of touchedFiles) {
    const doc = vscode.workspace.textDocuments.find((d) => d.uri.toString() === uri.toString());
    if (doc && doc.isDirty) { if (await doc.save()) { saved++; } }
  }
  originalSnapshots.clear();
  touchedFiles = [];
  return saved;
}

// Rechaza todos: restaura cada archivo a su snapshot original (sin guardar lo del agente).
async function rejectAll(): Promise<number> {
  let reverted = 0;
  for (const uri of touchedFiles) {
    const original = originalSnapshots.get(uri.toString());
    if (original === undefined) { continue; }
    const doc = await vscode.workspace.openTextDocument(uri);
    const full = new vscode.Range(
      new vscode.Position(0, 0),
      doc.lineAt(doc.lineCount - 1).range.end
    );
    const edit = new vscode.WorkspaceEdit();
    edit.replace(uri, full, original);
    if (await vscode.workspace.applyEdit(edit)) { reverted++; }
  }
  originalSnapshots.clear();
  touchedFiles = [];
  return reverted;
}


const handler: vscode.ChatRequestHandler = async (
  request: vscode.ChatRequest,
  _context: vscode.ChatContext,
  stream: vscode.ChatResponseStream,
  _token: vscode.CancellationToken
) => {
  const command = request.command ?? '';
  const project = workspacePath();

  // HITL 1: nombre de la carpeta del informe. SOLO se pide cuando el usuario
  // pide EXPLÍCITAMENTE un análisis con /sast o /full.
  let folderName = '';
  if (command === 'sast' || command === 'full') {
    folderName =
      (await vscode.window.showInputBox({
        prompt: 'Nombre de la carpeta donde guardar el informe (enter = fecha/hora)',
        placeHolder: 'mi-auditoria',
        ignoreFocusOut: true,
      })) ?? '';
  }

  // HITL 2: para el DAST necesitamos la URL de la API ya desplegada.
  let baseUrl = '';
  let openapiPath = '';
  let authorized = false;

  if (command === 'full') {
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
        placeHolder: `¿Autorizas ejecutar Schemathesis y OWASP ZAP contra ${baseUrl}?`,
        ignoreFocusOut: true,
      });
      authorized = confirm === 'Sí, ejecutar DAST';
    } else {
      stream.markdown('No se proporcionó URL de la API. Cancelando análisis dinámico.');
    }
  }

  // Aviso de primera ejecución.
  try {
    const fr = await fetch(`${serverUrl()}/first-run`);
    if (fr.ok && ((await fr.json()) as { first_run: boolean }).first_run) {
      stream.markdown(
        '**Primera ejecución detectada.** Esta vez puede tardar varios ' +
        'minutos porque se descargan las reglas de Semgrep y la imagen Docker ' +
        'de OWASP ZAP. Las siguientes corridas serán mucho más rápidas.\n\n'
      );
    }
  } catch {
    /* si no responde, seguimos sin aviso */
  }

  stream.progress('Analizando su petición... (esto puede tardar un poco)');

  try {
    const result = await callAgent({
      prompt: request.prompt,
      command,
      project_path: project,
      output_base: project,
      folder_name: folderName,
      base_url: baseUrl,
      openapi_path: openapiPath,
      authorized,
    });

    let out = sanitizeForChat(result.answer);

    if (result.run_dir) {
      out += `\n\n_Reportes en:_ \`${result.run_dir}\``;
    }

    if (result.timings && Object.keys(result.timings).length > 0) {
      const labels: Record<string, string> = {
        semgrep: 'Semgrep (SAST)',
        razonamiento_llm: 'Razonamiento LLM',
        schemathesis: 'Schemathesis (DAST)',
        zap: 'OWASP ZAP (DAST)',
        total_analisis: 'Total del análisis',
        total_dast: 'Total DAST',
      };
      const totales = ['total_analisis', 'total_dast'];
      const porTool = Object.entries(result.timings).filter(([k]) => !totales.includes(k));
      const totalesPresentes = Object.entries(result.timings).filter(([k]) => totales.includes(k));
      out += '\n\n**Tiempos por herramienta:**\n';
      for (const [k, v] of porTool) { out += `- ${labels[k] ?? k}: ${v}s\n`; }
      for (const [k, v] of totalesPresentes) { out += `- **${labels[k] ?? k}: ${v}s**\n`; }
    }

    const fixes = result.fixes ?? [];
    if (fixes.length > 0) {
      proposalFixes = fixes;
      proposalSessionActive = true;
      proposalSessionFinalized = false;
      out += `\n\n## Cambios sugeridos (${fixes.length})\n`;
      out += 'Cada propuesta indica el archivo y la línea afectada. Pulsa ' +
        '**Ver cambios** para abrir un diff lado a lado con el código actual y el ' +
        'código sugerido. Nada se modifica hasta que pulses **Aceptar cambios**. ' +
        'La guía completa quedó en `fixes.md`.\n\n';
      for (const fix of fixes) {
        const severity = fix.severity ? ` · ${fix.severity}` : '';
        out += `- **#${fix.id} ${fix.vulnerability}**${severity} — ` +
          `\`${fix.file}${fix.line ? `:${fix.line}` : ''}\`\n`;
      }
    }

    // UNA sola emisión del informe completo -> no colapsa en "Completed N steps".
    stream.markdown(out);

    // Una acción para la sugerencia inline y otra para aceptar todo; evita una
    // columna de botones por cada vulnerabilidad.
    if (fixes.length > 0) {
      stream.button({
        command: 'apisec.chooseInlineFix',
        title: 'Revisar y aceptar/rechazar uno por uno',
        arguments: [fixes],
      });
      stream.button({
        command: 'apisec.acceptProposal',
        title: 'Aceptar cambios pendientes',
        arguments: [fixes],
      });
      stream.button({
        command: 'apisec.rejectProposal',
        title: 'Rechazar todos',
        arguments: [fixes],
      });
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

  // Provider del contenido ORIGINAL (snapshot en disco), read-only. Lo usa el
  // QuickDiffProvider para pintar el gutter verde/rojo.
  const originalProvider = new (class implements vscode.TextDocumentContentProvider {
    provideTextDocumentContent(uri: vscode.Uri): string {
      // El path del uri virtual corresponde al uri real del archivo.
      const realUri = uri.with({ scheme: 'file' });
      return originalSnapshots.get(realUri.toString()) ?? '';
    }
  })();
  context.subscriptions.push(
    vscode.workspace.registerTextDocumentContentProvider(ORIGINAL_SCHEME, originalProvider)
  );
  const proposalProvider = new (class implements vscode.TextDocumentContentProvider {
    provideTextDocumentContent(uri: vscode.Uri): string {
      return proposalContents.get(uri.with({ scheme: 'file' }).toString()) ?? '';
    }
  })();
  context.subscriptions.push(
    vscode.workspace.registerTextDocumentContentProvider(PROPOSAL_SCHEME, proposalProvider)
  );
  context.subscriptions.push(
    vscode.languages.registerInlineCompletionItemProvider({ scheme: 'file' }, {
      provideInlineCompletionItems(
        document: vscode.TextDocument,
        position: vscode.Position
      ): vscode.InlineCompletionList {
        if (!inlineFix ||
            document.uri.toString() !== inlineFix.uri.toString() ||
            position.line !== inlineFix.range.start.line) {
          return { items: [] };
        }
        return {
          items: [new vscode.InlineCompletionItem(inlineFix.replacement, inlineFix.range)],
        };
      },
    })
  );

  // SourceControl con QuickDiffProvider: compara el archivo (editado/dirty)
  // contra su snapshot original -> aparecen las barras de cambio en el gutter.
  quickDiffSC = vscode.scm.createSourceControl('apisec', 'API Security');
  quickDiffSC.quickDiffProvider = {
    provideOriginalResource(uri: vscode.Uri): vscode.Uri | undefined {
      if (!originalSnapshots.has(uri.toString())) { return undefined; }
      return uri.with({ scheme: ORIGINAL_SCHEME });
    },
  };
  context.subscriptions.push(quickDiffSC);

  // Comando principal: aplica los cambios y abre el primer archivo con su diff.
  context.subscriptions.push(
    vscode.commands.registerCommand('apisec.previewChanges', async (fixes: Fix[]) => {
      if (!fixes || fixes.length === 0) {
        vscode.window.showInformationMessage('No hay cambios para revisar.');
        return;
      }
      const { prepared, skipped } = await prepareProposal(fixes);
      if (prepared === 0) {
        vscode.window.showWarningMessage(
          'No pude ubicar en el código los cambios propuestos. Revísalos en fixes.md.'
        );
        return;
      }
      await showProposal(0);
      let message = `Preparé ${prepared} cambio(s) en ${proposalFiles.length} archivo(s). ` +
        'El diff es solo una vista previa; tus archivos siguen sin cambios.';
      if (skipped.length > 0) {
        message += ` ${skipped.length} no se pudieron ubicar.`;
      }
      vscode.window.showInformationMessage(message);
    }),
    vscode.commands.registerCommand('apisec.nextProposal', async () => {
      if (proposalFiles.length === 0) {
        vscode.window.showInformationMessage('No hay una propuesta abierta.');
        return;
      }
      await showProposal(proposalFileIndex + 1);
    }),
    vscode.commands.registerCommand('apisec.chooseInlineFix', async (fixes: Fix[]) => {
      if (!proposalSessionActive && !proposalSessionFinalized && fixes?.length) {
        proposalFixes = fixes;
        proposalSessionActive = true;
      }
      await chooseInlineFix();
    }),
    vscode.commands.registerCommand('apisec.acceptProposal', async (fixes: Fix[]) => {
      if (!proposalSessionActive && !proposalSessionFinalized && fixes?.length) {
        proposalFixes = fixes;
        proposalSessionActive = true;
      }
      if (proposalFixes.length === 0) {
        vscode.window.showInformationMessage('No hay cambios propuestos para aceptar.');
        return;
      }
      const { applied, skipped } = await applyAllFixes(proposalFixes);
      if (applied === 0) {
        proposalFixes = skipped;
        vscode.window.showWarningMessage('No se pudieron aplicar los cambios propuestos.');
        return;
      }
      const touchedCount = touchedFiles.length;
      const saved = await acceptAll();
      // Los fixes que no se pudieron ubicar siguen pendientes; los aplicados
      // dejan de aparecer aunque el botón original del chat conserve sus args.
      proposalFixes = skipped;
      if (proposalFixes.length === 0) {
        clearProposalState();
      }
      vscode.window.showInformationMessage(
        saved === touchedCount
          ? `Acepté y guardé ${saved} archivo(s) con ${applied} cambio(s).`
          : `Apliqué ${applied} cambio(s); se guardaron ${saved} archivo(s).`
      );
    }),
    vscode.commands.registerCommand('apisec.rejectProposal', async () => {
      // Si ya se habían aplicado cambios en archivos (p. ej. "Aceptar este" o
      // "Aceptar todos" antes de rechazar), hay que REVERTIRLOS, no solo limpiar
      // la lista de pendientes. rejectAll restaura los archivos a su original y
      // limpia touchedFiles/originalSnapshots.
      const reverted = await rejectAll();
      clearProposalState();
      await vscode.commands.executeCommand('workbench.action.closeActiveEditor');
      vscode.window.showInformationMessage(
        reverted > 0
          ? `Propuesta descartada. Se revirtieron los cambios en ${reverted} archivo(s).`
          : 'Propuesta descartada. No se modificó ningún archivo.'
      );
    }),
    vscode.commands.registerCommand('apisec.applyAndReview', async (fixes: Fix[]) => {
      if (!fixes || fixes.length === 0) {
        vscode.window.showInformationMessage('No hay cambios para aplicar.');
        return;
      }
      const { applied, skipped } = await applyAllFixes(fixes);
      if (applied === 0) {
        vscode.window.showWarningMessage(
          'No pude localizar en el código ninguno de los cambios propuestos. ' +
          'Revísalos manualmente en fixes.md.'
        );
        return;
      }
      await showFileWithChanges(0);
      let msg = `Apliqué ${applied} cambio(s) en ${touchedFiles.length} archivo(s) ` +
        '(sin guardar). Revisa el diff en el margen: revierte un bloque para ' +
        'rechazarlo o déjalo para aceptarlo.';
      if (skipped.length > 0) {
        msg += ` ${skipped.length} no se pudieron ubicar (están en fixes.md).`;
      }
      vscode.window.showInformationMessage(msg);
    }),
    // Navegar al siguiente archivo con cambios.
    vscode.commands.registerCommand('apisec.nextChange', async () => {
      if (touchedFiles.length === 0) {
        vscode.window.showInformationMessage('No hay más cambios por revisar.');
        return;
      }
      await showFileWithChanges(currentFileIndex + 1);
    }),
    // Aceptar todo: guarda los archivos tocados.
    vscode.commands.registerCommand('apisec.acceptAll', async () => {
      const saved = await acceptAll();
      clearProposalState();
      vscode.window.showInformationMessage(
        saved > 0 ? `Cambios guardados en ${saved} archivo(s).` : 'No había cambios sin guardar.'
      );
    }),
    // Rechazar todo: restaura los archivos a su estado original.
    vscode.commands.registerCommand('apisec.rejectAll', async () => {
      const reverted = await rejectAll();
      clearProposalState();
      vscode.window.showInformationMessage(
        reverted > 0 ? `Se revirtieron los cambios en ${reverted} archivo(s).` : 'No había cambios que revertir.'
      );
    })
  );

  // Acciones en la barra de comandos (paleta) para navegar/aceptar/rechazar.
  // Se exponen también como comandos normales por si el usuario los invoca.
}

export function deactivate() {}
