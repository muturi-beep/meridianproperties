// migrate-legacy-org.js
//
// ONE-TIME migration for databases that had data BEFORE multi-tenancy
// (the Organization model) was added to the app.
//
// What it does:
//   1. Creates a single "Legacy Organization" if one doesn't already exist.
//   2. Finds every User, Unit ("products" collection), Maintenance, and
//      Payment document that has NO `organization` field set, and sets it
//      to point at that Legacy Organization.
//
// This does NOT delete or overwrite any existing data — it only ADDS the
// missing `organization` field to old documents so they work with the
// current multi-tenant schema. Documents that already have an
// `organization` field (e.g. accounts created after multi-tenancy shipped)
// are left completely untouched.
//
// USAGE:
//   1. Make sure your .env has the correct MONGO_URI (the Atlas URI with
//      your existing database name in it).
//   2. Run:  node migrate-legacy-org.js
//   3. Read the console output — it tells you exactly how many documents
//      were updated in each collection.
//   4. After this succeeds, your old accounts can log in again.

require('dotenv').config();
const mongoose = require('mongoose');
const crypto = require('crypto');

function generateInviteCode() {
  const raw = crypto.randomBytes(4).toString('hex').toUpperCase();
  return `${raw.slice(0, 4)}-${raw.slice(4)}`;
}

async function run() {
  if (!process.env.MONGO_URI) {
    console.error('❌ MONGO_URI is not set in .env — aborting.');
    process.exit(1);
  }

  await mongoose.connect(process.env.MONGO_URI);
  console.log('✅ Connected to MongoDB');
  console.log('📦 Using database:', mongoose.connection.db.databaseName);

  const db = mongoose.connection.db;
  const organizations = db.collection('organizations');
  const users = db.collection('users');
  const units = db.collection('products');       // Unit model is registered as 'Product'
  const maintenance = db.collection('maintenances');
  const payments = db.collection('payments');

  // ── Step 1: find or create the Legacy Organization ──────────────────
  let legacyOrg = await organizations.findOne({ slug: 'legacy-organization' });

  if (!legacyOrg) {
    const inviteCode = generateInviteCode();
    const result = await organizations.insertOne({
      name: 'Legacy Organization',
      slug: 'legacy-organization',
      inviteCode,
      createdAt: new Date(),
    });
    legacyOrg = { _id: result.insertedId, name: 'Legacy Organization', inviteCode };
    console.log(`✅ Created Legacy Organization (invite code: ${inviteCode})`);
  } else {
    console.log(`ℹ️  Legacy Organization already exists (invite code: ${legacyOrg.inviteCode})`);
  }

  const orgId = legacyOrg._id;

  // ── Step 2: backfill every collection that's missing `organization` ─
  const collectionsToFix = [
    { name: 'users', collection: users },
    { name: 'products (units)', collection: units },
    { name: 'maintenance', collection: maintenance },
    { name: 'payments', collection: payments },
  ];

  for (const { name, collection } of collectionsToFix) {
    const filter = {
      $or: [{ organization: { $exists: false } }, { organization: null }],
    };
    const countBefore = await collection.countDocuments(filter);
    if (countBefore === 0) {
      console.log(`ℹ️  ${name}: nothing to migrate (0 documents missing organization).`);
      continue;
    }
    const result = await collection.updateMany(filter, { $set: { organization: orgId } });
    console.log(`✅ ${name}: linked ${result.modifiedCount} of ${countBefore} document(s) to Legacy Organization.`);
  }

  console.log('\n🎉 Migration complete. Old accounts should now be able to log in.');
  console.log(`   Legacy Organization invite code: ${legacyOrg.inviteCode}`);
  console.log('   (Any of your old "management" role users can see this invite code');
  console.log('    in the app after logging in, to invite teammates into the same org.)');

  await mongoose.disconnect();
}

run().catch(err => {
  console.error('❌ Migration failed:', err.message);
  process.exit(1);
});
