import re
from dataclasses import dataclass
from pathlib import Path


_workspace_root = Path(__file__).resolve().parents[2]
_container_knowledge_base = Path("/app/knowledge_base")
KNOWLEDGE_BASE = (
    _container_knowledge_base
    if _container_knowledge_base.exists()
    else _workspace_root / "knowledge_base"
)
TOKEN_PATTERN = re.compile(r"[a-z0-9][a-z0-9_-]{1,}")


@dataclass(frozen=True)
class RetrievedDocument:
    name: str
    content: str
    score: int


def retrieve_context(query: str, limit: int = 3) -> list[RetrievedDocument]:
    query_tokens = set(TOKEN_PATTERN.findall(query.casefold()))
    if not query_tokens:
        return []

    documents: list[RetrievedDocument] = []
    for path in sorted(KNOWLEDGE_BASE.rglob("*.md")):
        content = path.read_text(encoding="utf-8")
        document_tokens = TOKEN_PATTERN.findall(content.casefold())
        score = sum(1 for token in document_tokens if token in query_tokens)
        if score:
            documents.append(
                RetrievedDocument(
                    name=path.relative_to(KNOWLEDGE_BASE).as_posix(),
                    content=content,
                    score=score,
                )
            )
    return sorted(documents, key=lambda item: (-item.score, item.name))[:limit]
