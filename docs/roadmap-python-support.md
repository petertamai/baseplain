# Roadmap: Python Language Support

## What needs to change

The engine architecture (symbol table → analysis passes → formatted output) is language-agnostic. The extraction layer is not. Python support requires a parallel extraction layer.

## Reusable as-is (0 changes)

| Component | Why it works |
|-----------|-------------|
| `graph_builder.py` | Builds networkx graph from edges — doesn't care about language |
| `graph_output.py` | Text/JSON/PNG output — language-agnostic |
| `output_paths.py` | `.baseplain/` path generation |
| `boundaries.py` | Checks imports against YAML rules — same logic |
| `domain_grouping.py` | Groups by annotation or directory |
| `annotation_query.py` | Searches annotation values |
| `diff_structure.py` | Uses `apted` tree edit distance — needs Python AST nodes but same algorithm |
| `diff_aware.py` | Git diff — language-agnostic |
| `sink_registry.py` | Config loading — just needs Python presets added |
| `format_*` functions | All formatters are language-agnostic |

## Needs Python-specific implementation

### 1. Parser + AST extraction (new file: `python_parser.py`)

Replace `tree-sitter-typescript` with `tree-sitter-python`.

```bash
pip install tree-sitter-python
```

Parse `.py` files into tree-sitter ASTs. The `CombinedBaseplainper` class in the main script needs a Python branch for:
- File extension detection (`.py`)
- Grammar selection (`tree_sitter_python.language()`)
- Import/export extraction

### 2. Symbol table extraction (modify `symbol_table.py`)

**Python imports:**
```python
import os                              # → module import
from pathlib import Path               # → named import
from .utils import helper              # → relative import
from mypackage.module import Class     # → absolute import
import numpy as np                     # → aliased import
```

Tree-sitter node types: `import_statement`, `import_from_statement`

**Python exports — fundamentally different from JS/TS:**

Python has no `export` keyword. Everything at module level is "exported" by default. The convention is:
- `__all__ = ['func1', 'Class1']` — explicit public API
- `_private_func` — underscore prefix = private by convention
- Everything else is public

Detection approach:
1. If `__all__` is defined, those are the exports
2. Otherwise, all top-level `def`, `class`, and variable assignments without `_` prefix
3. Functions/classes inside other functions/classes are NOT exports

### 3. Import resolution (new file: `python_resolver.py`)

Python import resolution is complex:
- Relative imports: `from .utils import X` → resolve relative to current package
- Absolute imports: `from mypackage.module import X` → resolve via `sys.path`
- Namespace packages, `__init__.py` files, `setup.py`/`pyproject.toml` package roots

Minimal viable approach:
1. Find the project root (directory with `pyproject.toml`, `setup.py`, or `setup.cfg`)
2. Resolve relative imports from the importing file's directory
3. Resolve absolute imports from the project root
4. Skip stdlib and third-party packages (like we skip `node_modules`)

### 4. Sink presets for Python ORMs/frameworks (modify `sink_registry.py`)

```python
PYTHON_ORM_PRESETS = {
    'sqlalchemy': {
        'db_chain_markers': ['session', 'db'],
        'db_write_methods': frozenset({
            'add', 'add_all', 'delete', 'merge', 'commit', 'flush',
            'execute', 'bulk_save_objects', 'bulk_insert_mappings',
        }),
        'db_read_methods': frozenset({
            'query', 'get', 'scalar', 'scalars', 'first', 'all', 'one',
        }),
    },
    'django': {
        'db_chain_markers': ['objects'],
        'db_write_methods': frozenset({
            'create', 'update', 'delete', 'bulk_create', 'bulk_update',
            'get_or_create', 'update_or_create', 'save',
        }),
        'db_read_methods': frozenset({
            'get', 'filter', 'exclude', 'all', 'first', 'last',
            'count', 'exists', 'aggregate', 'values', 'values_list',
        }),
    },
    'tortoise': {
        'db_chain_markers': [],
        'db_write_methods': frozenset({
            'create', 'update', 'delete', 'save', 'bulk_create', 'bulk_update',
        }),
        'db_read_methods': frozenset({
            'get', 'filter', 'all', 'first', 'exists', 'count',
        }),
    },
    'peewee': {
        'db_chain_markers': [],
        'db_write_methods': frozenset({
            'create', 'insert', 'update', 'delete', 'save',
            'insert_many', 'bulk_create', 'bulk_update',
        }),
        'db_read_methods': frozenset({
            'get', 'select', 'where', 'first', 'count',
        }),
    },
}

PYTHON_FRAMEWORK_PRESETS = {
    'fastapi': {
        'entry_files': frozenset(),
        'consumed_exports': frozenset(),
        'route_file_markers': ['router', 'routes', 'endpoints', 'api'],
        'handler_names': [],  # FastAPI uses @router.post decorators
        'input_patterns': [
            {'text': 'request.json()', 'var': 'body', 'type': 'api_body'},
            {'text': ': Request', 'var': 'request', 'type': 'api_body'},
            # Pydantic model parameters are auto-validated by FastAPI
        ],
        'decorator_routes': True,  # @router.post("/path")
    },
    'django': {
        'entry_files': frozenset({'views.py', 'urls.py', 'admin.py'}),
        'consumed_exports': frozenset({'urlpatterns'}),
        'route_file_markers': ['views', 'viewsets', 'serializers'],
        'handler_names': ['get', 'post', 'put', 'patch', 'delete'],
        'input_patterns': [
            {'text': 'request.data', 'var': 'data', 'type': 'api_body'},
            {'text': 'request.POST', 'var': 'POST', 'type': 'api_body'},
            {'text': 'request.FILES', 'var': 'FILES', 'type': 'form_data'},
        ],
    },
    'flask': {
        'entry_files': frozenset(),
        'consumed_exports': frozenset(),
        'route_file_markers': ['routes', 'views', 'blueprints'],
        'handler_names': [],  # Flask uses @app.route decorators
        'input_patterns': [
            {'text': 'request.json', 'var': 'body', 'type': 'api_body'},
            {'text': 'request.form', 'var': 'form', 'type': 'form_data'},
            {'text': 'request.files', 'var': 'files', 'type': 'form_data'},
        ],
        'decorator_routes': True,
    },
}

PYTHON_VALIDATION_PRESETS = {
    'pydantic': [
        'model_validate(', '.model_dump(', 'BaseModel',
        'validator(', 'field_validator(',
    ],
    'marshmallow': [
        '.load(', '.dump(', 'Schema',
        'validate(', 'fields.',
    ],
    'cerberus': [
        'Validator(', '.validate(',
    ],
    'django_forms': [
        'is_valid()', 'cleaned_data', 'Form(',
        'ModelForm(', 'Serializer(',
    ],
}
```

### 5. Entry point discovery for Python frameworks

**FastAPI:** Decorator-based routes
```python
@router.post("/users")
async def create_user(user: UserCreate, db: Session = Depends(get_db)):
```
Detection: find `@router.post/get/put/delete` decorators, the decorated function is the entry point.

**Django:** Class-based and function-based views
```python
class UserViewSet(ModelViewSet):
    def create(self, request):
        ...

def create_user(request):
    ...
```
Detection: find classes inheriting from `ViewSet`/`APIView`, or functions with `request` parameter in `views.py` files.

**Flask:** Decorator-based routes (like FastAPI)
```python
@app.route("/users", methods=["POST"])
def create_user():
    data = request.json
```

### 6. Python-specific annotation system

Python already has docstrings. The annotation extraction could read:
```python
"""
@PATTERN: Repository pattern with SQLAlchemy
@CRITICAL: Never commit inside a transaction context
@DOMAIN: billing
"""
```

Same format as the TypeScript JSDoc annotations — just in Python docstrings instead. The `extract_annotations` method in the main script needs a Python branch that reads `"""..."""` blocks instead of `/** ... */`.

## Implementation phases

### Phase 1: Basic baseplain (read-only features)
- tree-sitter-python parsing
- Import extraction (`import`, `from ... import`)
- Export detection (`__all__`, top-level defs)
- Import resolution (relative + absolute from project root)
- Codemap output (path compression, function listing)
- File filtering, content filtering
- **~500 lines of new code**

### Phase 2: Symbol table + analysis features
- Cross-file symbol resolution
- Dead exports (functions never imported)
- Trace, impact analysis
- Call graph
- Dependency graph edges
- **~300 lines adapting existing modules**

### Phase 3: Security + mutations
- Python ORM sink presets (SQLAlchemy, Django, Tortoise)
- Framework entry point detection (FastAPI, Django, Flask)
- Validation library recognition (Pydantic, Marshmallow)
- Mutation tracking with Python patterns
- Data flow / taint tracking
- Security audit
- **~400 lines adapting existing modules**

## Architecture decision: one tool or two?

**Option A: Single tool with language detection**
- `baseplain /path/to/project` auto-detects Python vs TypeScript
- Pros: one command, unified output format
- Cons: main script gets complex, testing matrix doubles

**Option B: Separate `baseplain-py` command**
- Shares library modules but has its own parser + extraction
- Pros: clean separation, can evolve independently
- Cons: two commands to remember

**Recommendation: Option A** — auto-detect by file extension. If scan root has `.py` files but no `.ts` files, use Python parser. If mixed, let the user specify with `-e .py`.

## Dependencies

```bash
pip install tree-sitter-python  # only new dependency
```

All other dependencies (`tree-sitter`, `networkx`, `matplotlib`, `apted`, `gitpython`) are already installed.

## Estimated effort

| Phase | New code | Modified code | Features unlocked |
|-------|----------|---------------|-------------------|
| Phase 1 | ~500 lines | ~100 lines | Codemap, filtering, graph, diff-aware |
| Phase 2 | ~300 lines | ~150 lines | Trace, impact, dead exports, call graph |
| Phase 3 | ~400 lines | ~200 lines | Security audit, mutations, data flow |
| **Total** | **~1,200 lines** | **~450 lines** | All 18 features |
