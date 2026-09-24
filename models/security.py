from enum import Enum

from pydantic import BaseModel, Field


class ResponseType(str, Enum):
    """Tipo de respuesta según la clasificación de la consulta del usuario.

    Refleja las ramas del flujo del agente para evitar mezclar fases (p. ej.
    pedir autorización y a la vez entregar un informe de vulnerabilidades).
    """

    CONCEPTUAL = "conceptual"
    AUTHORIZATION_REQUEST = "authorization_request"
    SECURITY_REPORT = "security_report"
    OFFTOPIC = "offtopic"


class Vulnerability(BaseModel):
    """Hallazgo de seguridad validado por el agente."""

    type: str = Field(description="Tipo de vulnerabilidad")
    cwe: str | None = Field(
        default=None, description="Categoría CWE si puede determinarse")
    severity: str = Field(description="Severidad: crítica, alta, media o baja")
    location: str = Field(description="Archivo, línea o fragmento afectado")
    explanation: str = Field(
        description="Por qué el hallazgo representa un riesgo")
    recommendation: str = Field(description="Corrección concreta recomendada")


class SecurityAnalysis(BaseModel):
    """Respuesta estructurada del agente.

    El campo response_type indica en qué fase del flujo está la respuesta y
    determina qué otros campos deben rellenarse:

    - conceptual / offtopic / authorization_request: solo se usa 'message'.
      vulnerabilities debe quedar vacío y follow_up vacío.
    - security_report: 'message' introduce el informe, 'vulnerabilities' lista
      los hallazgos y 'follow_up' hace UNA sola pregunta de seguimiento.
    """

    response_type: ResponseType = Field(
        description=(
            "Fase de la respuesta: 'conceptual' (explicar la API), "
            "'authorization_request' (pedir permiso para usar herramientas), "
            "'security_report' (informe con hallazgos) u 'offtopic'."
        )
    )
    message: str = Field(description="Respuesta principal para el usuario")
    vulnerabilities: list[Vulnerability] = Field(
        default_factory=list,
        description=(
            "Vulnerabilidades confirmadas. SOLO se rellena cuando response_type "
            "es 'security_report'; en los demás casos debe quedar vacío."
        ),
    )
    follow_up: str | None = Field(
        default=None,
        description=(
            "Una única pregunta de seguimiento opcional al final. Úsala solo en "
            "'security_report' para ofrecer resolver las vulnerabilidades paso a "
            "paso. No repitas aquí lo que ya está en 'message'."
        ),
    )


def format_analysis(analysis: SecurityAnalysis) -> str:
    """Convierte la respuesta validada en un mensaje legible para consola.

    Renderiza según response_type para no mezclar fases ni repetir preguntas.
    """
    output = [analysis.message.strip()]

    if analysis.response_type == ResponseType.SECURITY_REPORT and analysis.vulnerabilities:
        output.append("\nHemos detectado las siguientes vulnerabilidades:\n")
        for index, vulnerability in enumerate(analysis.vulnerabilities, 1):
            output.append(
                f"{index}. {vulnerability.type} ({vulnerability.severity})\n"
                f"   Ubicación: {vulnerability.location}\n"
                f"   CWE: {vulnerability.cwe or 'No determinada'}\n"
                f"   Riesgo: {vulnerability.explanation}\n"
                f"   Corrección: {vulnerability.recommendation}"
            )

    if (
        analysis.response_type == ResponseType.SECURITY_REPORT
        and analysis.follow_up
        and analysis.follow_up.strip()
    ):
        output.append(f"\n{analysis.follow_up.strip()}")

    return "\n".join(output)
