const appUser = process.env.MONGO_APP_USER;
const appPassword = process.env.MONGO_APP_PASSWORD;

if (!appUser || !appPassword) {
  throw new Error("MONGO_APP_USER and MONGO_APP_PASSWORD must be set for MongoDB initialization.");
}

const adminDb = db.getSiblingDB("admin");
adminDb.createUser({
  user: appUser,
  pwd: appPassword,
  roles: [
    { role: "readWrite", db: "user_db" },
    { role: "readWrite", db: "product_db" },
    { role: "readWrite", db: "order_db" },
    { role: "readWrite", db: "auth_db" },
  ],
});
