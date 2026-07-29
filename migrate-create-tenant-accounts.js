/**
 * One-time migration: create real tenant login accounts for tenants who
 * already exist in the database (recorded in Units and/or Payments) but
 * predate the login system, so nobody has to "sign up" manually.
 *
 * What it does:
 *   1. Scans the Unit ("Product") collection and the Payment collection for
 *      distinct tenant names.
 *   2. For each name that doesn't already have a matching User account,
 *      creates one with role "tenant", a generated placeholder email, and a
 *      random temporary password (hashed with bcrypt).
 *   3. Prints a table of every account it created — including the temporary
 *      password — so you can hand those credentials to each tenant.
 *   4. Backfills Payment.tenantId for any payments matching a name that now
 *      has a real account, so payments are linked by ID, not just by name.
 *
 * IMPORTANT: this script generates PLACEHOLDER emails
 * (firstname.lastname@meridianproperties.local) because your existing
 * records only ever stored tenant names, not emails. Tenants can log in
 * immediately using that placeholder email + the temporary password shown
 * below, and should update their email/password via "Edit Profile" once
 * they're in.
 *
 * Run once with:  node migrate-create-tenant-accounts.js
 * Safe to re-run — it skips any tenant who already has an account, and only
 * fills in tenantId where it's still empty.
 */
require('dotenv').config();
const mongoose = require('mongoose');
const bcrypt   = require('bcryptjs');

/* ── Minimal schemas — mirrors server.js exactly ─────────── */
const unitSchema = new mongoose.Schema({
  name: String, price: Number, property: String,
  tenant: String, floor: String, status: String, createdAt: Date,
});
const userSchema = new mongoose.Schema({
  firstName: String, lastName: String, email: String, phone: String,
  role: String, password: String, avatar: String, createdAt: Date,
});
const paymentSchema = new mongoose.Schema({
  tenant: String, tenantId: mongoose.Schema.Types.ObjectId,
  property: String, unit: String, amount: Number, type: String,
  status: String, method: String, date: Date, reference: String, createdAt: Date,
});

const Unit    = mongoose.model('Product', unitSchema);
const User    = mongoose.model('User', userSchema);
const Payment = mongoose.model('Payment', paymentSchema);

/* ── Helpers ──────────────────────────────────────────────── */
function generateTempPassword() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
  let out = '';
  for (let i = 0; i < 10; i++) out += chars[Math.floor(Math.random() * chars.length)];
  return out;
}

function slugify(str) {
  return str.toLowerCase().trim().replace(/[^a-z0-9]+/g, '.').replace(/^\.+|\.+$/g, '');
}

function splitName(fullName) {
  const parts = fullName.trim().split(/\s+/);
  const firstName = parts[0] || 'Tenant';
  const lastName  = parts.length > 1 ? parts.slice(1).join(' ') : 'Resident';
  return { firstName, lastName };
}

const IGNORE_NAMES = new Set(['', '—', 'vacant', 'n/a', 'none']);

async function run() {
  await mongoose.connect(process.env.MONGO_URI);
  console.log('✅ Connected to MongoDB\n');

  /* ── 1. Collect every distinct tenant name from Units + Payments ── */
  const units    = await Unit.find();
  const payments = await Payment.find();

  const names = new Set();
  units.forEach(u => {
    const n = (u.tenant || '').trim();
    if (n && !IGNORE_NAMES.has(n.toLowerCase())) names.add(n);
  });
  payments.forEach(p => {
    const n = (p.tenant || '').trim();
    if (n && !IGNORE_NAMES.has(n.toLowerCase())) names.add(n);
  });

  console.log(`Found ${names.size} distinct tenant name(s) across Units and Payments.\n`);

  /* ── 2. Create an account for each name that doesn't have one yet ── */
  const created = [];   // { name, email, password }
  const skipped = [];   // names that already had an account

  for (const fullName of names) {
    const { firstName, lastName } = splitName(fullName);

    // Skip if a tenant account with this exact name already exists
    const existing = await User.findOne({
      role: 'tenant',
      firstName: new RegExp(`^${firstName}$`, 'i'),
      lastName:  new RegExp(`^${lastName}$`, 'i'),
    });
    if (existing) {
      skipped.push(fullName);
      continue;
    }

    // Build a unique placeholder email
    let baseSlug = slugify(fullName) || 'tenant';
    let email = `${baseSlug}@meridianproperties.local`;
    let suffix = 1;
    while (await User.findOne({ email })) {
      suffix += 1;
      email = `${baseSlug}${suffix}@meridianproperties.local`;
    }

    const tempPassword = generateTempPassword();
    const hashedPassword = await bcrypt.hash(tempPassword, 10);

    const user = new User({
      firstName, lastName, email,
      phone: '',
      role: 'tenant',
      password: hashedPassword,
      avatar: '',
    });
    await user.save();

    created.push({ name: fullName, email, password: tempPassword });
  }

  /* ── 3. Backfill Payment.tenantId now that accounts exist ── */
  const tenantUsers = await User.find({ role: 'tenant' });
  const byName = new Map(
    tenantUsers.map(u => [`${u.firstName} ${u.lastName}`.trim().toLowerCase(), u._id])
  );

  let linked = 0;
  const unmatchedPayments = [];
  for (const p of payments) {
    if (p.tenantId) continue; // already linked
    const key = (p.tenant || '').trim().toLowerCase();
    const userId = byName.get(key);
    if (userId) {
      p.tenantId = userId;
      await p.save();
      linked++;
    } else if (p.tenant && !IGNORE_NAMES.has(key)) {
      unmatchedPayments.push(p.tenant);
    }
  }

  /* ── 4. Print summary ── */
  console.log('════════════════════════════════════════════════════════════');
  console.log(`✅ Created ${created.length} new tenant account(s).`);
  console.log(`↷  Skipped ${skipped.length} name(s) — account already existed.`);
  console.log(`🔗 Linked ${linked} payment(s) to their tenant account (tenantId).`);
  if (unmatchedPayments.length) {
    console.log(`⚠️  ${unmatchedPayments.length} payment(s) still unmatched (name mismatch) — check spelling for: ${[...new Set(unmatchedPayments)].join(', ')}`);
  }
  console.log('════════════════════════════════════════════════════════════\n');

  if (created.length > 0) {
    console.log('NEW TENANT LOGIN CREDENTIALS — share these with each tenant:\n');
    console.log('Name'.padEnd(28) + 'Email'.padEnd(40) + 'Temporary Password');
    console.log('-'.repeat(90));
    created.forEach(c => {
      console.log(c.name.padEnd(28) + c.email.padEnd(40) + c.password);
    });
    console.log('\nEach tenant should sign in at /index.html with role "Tenant", using the');
    console.log('email + temporary password above, then update their email and password');
    console.log('from their profile once logged in.\n');
  } else {
    console.log('No new accounts were needed — every tenant already has one.\n');
  }

  await mongoose.disconnect();
}

run().catch(err => {
  console.error('❌ Migration failed:', err.message);
  process.exit(1);
});