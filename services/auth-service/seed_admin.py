import argparse
import asyncio
import os
import sys

from motor.motor_asyncio import AsyncIOMotorClient
from password_utils import (
    BCRYPT_COST_FACTOR,
    hash_password_v2,
    validate_password_input,
    validate_username_input,
)

from shared.security_config import get_mongo_uri, get_password_pepper


async def seed_admin(username: str, password: str) -> None:
    mongo_uri = get_mongo_uri()
    pepper = get_password_pepper()
    display_username, norm_username = validate_username_input(username)
    validate_password_input(password, check_common=False)

    client = AsyncIOMotorClient(mongo_uri)
    try:
        db = client.get_default_database()
        users = db["users"]
        await users.create_index("username_normalized", unique=True)
        hashed = hash_password_v2(password, pepper=pepper, cost=BCRYPT_COST_FACTOR)
        existing = await users.find_one({"username_normalized": norm_username})
        if existing:
            await users.update_one(
                {"_id": existing["_id"]},
                {
                    "$set": {
                        "username": display_username,
                        "username_normalized": norm_username,
                        "role": "admin",
                        "password": hashed,
                        "hash_version": 2,
                    }
                },
            )
            print(f"Updated existing user '{display_username}' to role 'admin'.")
        else:
            await users.insert_one(
                {
                    "username": display_username,
                    "username_normalized": norm_username,
                    "password": hashed,
                    "hash_version": 2,
                    "role": "admin",
                    "tokens_valid_after": 0.0,
                }
            )
            print(f"Created admin user '{display_username}'.")
    finally:
        client.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Create or promote an admin user in auth_db.")
    parser.add_argument(
        "--username", default=os.getenv("ADMIN_USERNAME", ""), help="Admin username"
    )
    parser.add_argument(
        "--password", default=os.getenv("ADMIN_PASSWORD", ""), help="Admin password"
    )
    args = parser.parse_args()

    if not args.username or not args.password:
        print(
            "Error: Provide --username and --password, or set ADMIN_USERNAME and ADMIN_PASSWORD.",
            file=sys.stderr,
        )
        return 1

    asyncio.run(seed_admin(args.username, args.password))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
