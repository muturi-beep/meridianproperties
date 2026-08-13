/**
 * ONE-TIME MIGRATION — run this ONCE, before starting the new server.js,
 * if your database already has data from before multi-tenancy was added.
 *
 * It creates a single "Meridian Properties" organization and backfills
 * the `organization` field onto every existing User, Product (Unit),
 * Maintenance, and Payment document that doesn't have one yet.
 *
 * Usage:
 *   node migrate-add-default-org.js
 *
 * Safe to run more than once — it skips documents that already have an
 * `organization` field, and won't create a second default org if one
 * with the same slug already exists.
 */
require('dotenv').config();
const mongoose = require('mongoose');
const crypto   = require('crypto');

const DEFAULT_ORG_NAME = process.env.DEFAULT_ORG_NAME || 'Meridian Properties';

async function run() {
  await mongoose.connect(process.env.MONGO_URI);
  console.log('✅ Connected to MongoDB');

  const db = mongoose.connection.db;

  const orgs = db.collection('organizations');
  const users = db.collection('users');
  const products = db.collection('products');
  const maintenance = db.collection('maintenances');
  const payments = db.collection('payments');

  const slug = DEFAULT_ORG_NAME.toLowerCase().trim().replace(/[^a-z0-9]+/g, '-').replace(/(^-|-$)/g, '');

  let org = await orgs.findOne({ slug });
  if (!org) {
    const inviteCode = `${crypto.randomBytes(4).toString('hex').toUpperCase().slice(0, 4)}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
    const result = await orgs.insertOne({
      name: DEFAULT_ORG_NAME,
      slug,
      inviteCode,
      createdAt: new Date(),
    });
    org = { _id: result.insertedId, name: DEFAULT_ORG_NAME, slug, inviteCode };
    console.log(`✅ Created default organization "${DEFAULT_ORG_NAME}" — invite code: ${inviteCode}`);
  } else {
    console.log(`ℹ️  Default organization "${DEFAULT_ORG_NAME}" already exists (invite code: ${org.inviteCode}) — reusing it.`);
  }

  const orgId = org._id;

  for (const [label, collection] of [
    ['users', users],
    ['products (units)', products],
    ['maintenance', maintenance],
    ['payments', payments],
  ]) {
    const result = await collection.updateMany(
      { organization: { $exists: false } },
      { $set: { organization: orgId } }
    );
    console.log(`✅ Backfilled ${result.modifiedCount} ${label} document(s) into "${DEFAULT_ORG_NAME}"`);
  }

  console.log('\n🎉 Migration complete. Everyone who already had an account is now in the same');
  console.log(`   "${DEFAULT_ORG_NAME}" agency (invite code: ${org.inviteCode}), and their data is unchanged.`);
  console.log('   New signups can now create their own separate agencies.\n');

  await mongoose.disconnect();
}

run().catch(err => {
  console.error('❌ Migration failed:', err);
  process.exit(1);
});