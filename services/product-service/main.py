import os
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, ConfigDict

from shared.internal_auth import require_internal_auth
from shared.log_utils import configure_logging
from shared.mongo_utils import check_mongo_ready, retry_mongo_startup
from shared.security_config import get_mongo_uri

MONGO_URI = get_mongo_uri()
DOCS_ENABLED = os.getenv("DOCS_ENABLED", "false").strip().lower() == "true"
logger = configure_logging("product-service")

client = AsyncIOMotorClient(MONGO_URI)
db = client.get_default_database()
products_collection = db["products"]


class ProductCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str


def create_app(
    *,
    mongo_db: Any = None,
    docs_enabled: bool | None = None,
    seed_on_startup: bool = True,
) -> FastAPI:
    """Create a configured product-service FastAPI app (supports isolated test DB injection)."""
    owns_client = mongo_db is None
    active_db = db if owns_client else mongo_db
    active_products = products_collection if owns_client else active_db["products"]
    active_docs = DOCS_ENABLED if docs_enabled is None else docs_enabled

    async def _seed_initial_products() -> None:
        count = await active_products.count_documents({})
        if count == 0:
            await active_products.insert_many(
                [
                    {"name": "Laptop"},
                    {"name": "Phone"},
                ]
            )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if seed_on_startup:
            await retry_mongo_startup(_seed_initial_products, service_name="product-service")
        try:
            yield
        finally:
            if owns_client:
                client.close()

    app_inst = FastAPI(
        docs_url="/docs" if active_docs else None,
        redoc_url="/redoc" if active_docs else None,
        openapi_url="/openapi.json" if active_docs else None,
        lifespan=lifespan,
    )

    @app_inst.exception_handler(RequestValidationError)
    async def validation_exception_handler(_request: Request, exc: RequestValidationError):
        sanitized = [{k: v for k, v in err.items() if k != "input"} for err in exc.errors()]
        return JSONResponse(status_code=422, content={"detail": jsonable_encoder(sanitized)})

    @app_inst.get("/health")
    @app_inst.get("/health/live")
    async def health():
        return {"status": "ok", "service": "product-service"}

    @app_inst.get("/health/ready")
    async def health_ready():
        if owns_client:
            mongo_ok = await check_mongo_ready(client)
        else:
            try:
                await active_db.command("ping")
                mongo_ok = True
            except Exception:
                mongo_ok = False
        if not mongo_ok:
            return JSONResponse(
                status_code=503,
                content={
                    "status": "not_ready",
                    "service": "product-service",
                    "mongodb": "unavailable",
                },
            )
        return {"status": "ready", "service": "product-service", "mongodb": "ok"}

    @app_inst.get("/")
    async def get_products(_internal=Depends(require_internal_auth)):
        cursor = active_products.find({}, {"_id": 0, "name": 1})
        products_list = []
        async for document in cursor:
            products_list.append(document["name"])

        return {
            "service": "Product Service",
            "products": products_list,
        }

    @app_inst.post("/")
    async def create_product(product: ProductCreate, _internal=Depends(require_internal_auth)):
        existing_product = await active_products.find_one({"name": product.name})
        if existing_product:
            raise HTTPException(status_code=400, detail="Product already exists")

        await active_products.insert_one({"name": product.name})
        return {"message": "Product created successfully", "name": product.name}

    return app_inst


app = create_app()
