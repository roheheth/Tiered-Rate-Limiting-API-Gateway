import os
from contextlib import asynccontextmanager
from typing import Any

from bson import ObjectId
from fastapi import Depends, FastAPI, HTTPException, Request, status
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

logger = configure_logging("order-service")

client = AsyncIOMotorClient(MONGO_URI)
db = client.get_default_database()
orders_collection = db["orders"]


class OrderCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    order_id: int
    item: str | None = None


class OrderUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    item: str


def _get_caller_identity(request: Request) -> tuple[str, str]:
    user_id = request.headers.get("x-user-id", "").strip()
    user_role = request.headers.get("x-user-role", "").strip()
    if not user_id or not user_role:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing gateway identity headers",
        )
    return user_id, user_role


def _order_query(order_ref: str) -> dict:
    if order_ref.isdigit():
        return {"order_id": int(order_ref)}
    if ObjectId.is_valid(order_ref):
        return {"_id": ObjectId(order_ref)}
    return {"order_id": -1}


def _serialize_order(doc: dict) -> dict:
    return {
        "id": str(doc["_id"]),
        "order_id": doc["order_id"],
        "owner_id": doc.get("owner_id"),
        "item": doc.get("item"),
    }


def create_app(
    *,
    mongo_db: Any = None,
    docs_enabled: bool | None = None,
    seed_on_startup: bool = True,
) -> FastAPI:
    """Create a configured order-service FastAPI app (supports isolated test DB injection)."""
    owns_client = mongo_db is None
    active_db = db if owns_client else mongo_db
    active_orders = orders_collection if owns_client else active_db["orders"]
    active_docs = DOCS_ENABLED if docs_enabled is None else docs_enabled

    async def _seed_initial_orders() -> None:
        count = await active_orders.count_documents({})
        if count == 0:
            # Legacy seed records have no owner_id; only admins may access ownerless orders
            await active_orders.insert_many(
                [
                    {"order_id": 101},
                    {"order_id": 102},
                ]
            )
            logger.info("Seeded initial legacy orders (admin-only until owned).")

        ownerless_count = await active_orders.count_documents({"owner_id": {"$exists": False}})
        if ownerless_count > 0:
            logger.warning(
                f"Found {ownerless_count} legacy orders without owner_id; restricted to admin access only."
            )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if seed_on_startup:
            await retry_mongo_startup(_seed_initial_orders, service_name="order-service")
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
        return {"status": "ok", "service": "order-service"}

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
                    "service": "order-service",
                    "mongodb": "unavailable",
                },
            )
        return {"status": "ready", "service": "order-service", "mongodb": "ok"}

    @app_inst.get("/")
    async def get_orders(request: Request, _internal=Depends(require_internal_auth)):
        user_id, user_role = _get_caller_identity(request)
        query = {} if user_role == "admin" else {"owner_id": user_id}
        cursor = active_orders.find(query)
        items = []
        order_ids = []
        async for doc in cursor:
            items.append(_serialize_order(doc))
            order_ids.append(doc["order_id"])

        return {
            "service": "Order Service",
            "orders": order_ids,
            "items": items,
        }

    @app_inst.post("/")
    async def create_order(
        request: Request, order: OrderCreate, _internal=Depends(require_internal_auth)
    ):
        user_id, _ = _get_caller_identity(request)
        existing = await active_orders.find_one({"order_id": order.order_id})
        if existing:
            raise HTTPException(status_code=400, detail="Order already exists")

        doc = {
            "order_id": order.order_id,
            "owner_id": user_id,
            "item": order.item,
        }
        res = await active_orders.insert_one(doc)
        return {
            "message": "Order created successfully",
            "id": str(res.inserted_id),
            "order_id": order.order_id,
            "owner_id": user_id,
            "item": order.item,
        }

    @app_inst.get("/{order_ref}")
    async def get_order(order_ref: str, request: Request, _internal=Depends(require_internal_auth)):
        user_id, user_role = _get_caller_identity(request)
        doc = await active_orders.find_one(_order_query(order_ref))
        if not doc:
            raise HTTPException(status_code=404, detail="Order not found")

        if user_role != "admin" and doc.get("owner_id") != user_id:
            # Return 404 (not 403) so non-owners cannot enumerate order IDs
            raise HTTPException(status_code=404, detail="Order not found")

        return _serialize_order(doc)

    @app_inst.put("/{order_ref}")
    async def update_order(
        order_ref: str,
        body: OrderUpdate,
        request: Request,
        _internal=Depends(require_internal_auth),
    ):
        user_id, user_role = _get_caller_identity(request)
        doc = await active_orders.find_one(_order_query(order_ref))
        if not doc or (user_role != "admin" and doc.get("owner_id") != user_id):
            raise HTTPException(status_code=404, detail="Order not found")

        await active_orders.update_one(
            {"_id": doc["_id"]},
            {"$set": {"item": body.item}},
        )
        doc["item"] = body.item
        return {"message": "Order updated successfully", **_serialize_order(doc)}

    @app_inst.delete("/{order_ref}")
    async def delete_order(
        order_ref: str, request: Request, _internal=Depends(require_internal_auth)
    ):
        user_id, user_role = _get_caller_identity(request)
        doc = await active_orders.find_one(_order_query(order_ref))
        if not doc or (user_role != "admin" and doc.get("owner_id") != user_id):
            raise HTTPException(status_code=404, detail="Order not found")

        await active_orders.delete_one({"_id": doc["_id"]})
        return {"message": "Order deleted successfully", "order_id": doc["order_id"]}

    return app_inst


app = create_app()
