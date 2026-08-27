require('dotenv').config();
const express  = require('express');
const cors     = require('cors');
const mongoose = require('mongoose');
const bcrypt   = require('bcryptjs');
const jwt      = require('jsonwebtoken');
const crypto   = require('crypto');
const path     = require('path');

const app = express();

// CORS: defaults to '*' (unchanged behavior) so nothing breaks out of the
// box, but in production you should set ALLOWED_ORIGINS in .env to a
// comma-separated list of your real frontend origin(s), e.g.
//   ALLOWED_ORIGINS=https://app.yourdomain.com,https://yourdomain.com
// This matters once you have a mobile app / Android WebView pointed at a
// public API — an open '*' origin is fine for this Bearer-token API (no
// cookies are used, so there's no CSRF exposure), but a locked-down origin
// list is still better hygiene for anything handling payments/PII.
const allowedOrigins = process.env.ALLOWED_ORIGINS
  ? process.env.ALLOWED_ORIGINS.split(',').map(o => o.trim())
  : '*';
app.use(cors({ origin: allowedOrigins }));
app.use(express.json());

// Serve the static frontend (index.html, dashboard.html, etc.) from /public.
// This must come before the API routes' 404 fallback below, but placing it
// here is fine since none of the HTML filenames collide with API paths
// like /auth/..., /products, /maintenance, /payments, /organizations.
app.use(express.static(path.join(__dirname, 'public')));

const JWT_SECRET  = process.env.JWT_SECRET;
const JWT_EXPIRES = '7d';

if (!JWT_SECRET) {
  console.error('❌ JWT_SECRET is not set in .env — add it before starting the server.');
  process.exit(1);
}

/* ══════════════════════════════════════════════════════
   ORGANIZATION SCHEMA  (new — the multi-tenancy root)
   Every other collection (User, Unit, Maintenance, Payment)
   carries an `organization` field that points back here.
   ALL reads/writes on those collections are scoped to
   req.user.organizationId — that scoping is what makes this
   multi-tenant instead of just multi-user.
══════════════════════════════════════════════════════ */
const organizationSchema = new mongoose.Schema({
  name:       { type: String, required: true, trim: true },
  slug:       { type: String, required: true, unique: true, lowercase: true, trim: true },
  inviteCode: { type: String, required: true, unique: true }, // teammates use this to join at signup
  createdAt:  { type: Date, default: Date.now },
});

const Organization = mongoose.model('Organization', organizationSchema);

// Turns "Meridian Properties" into "meridian-properties", de-duped with a
// short random suffix if that slug is already taken.
async function generateUniqueSlug(name) {
  const base = name.toLowerCase().trim().replace(/[^a-z0-9]+/g, '-').replace(/(^-|-$)/g, '') || 'agency';
  let slug = base;
  let attempt = 0;
  while (await Organization.exists({ slug })) {
    attempt += 1;
    slug = `${base}-${crypto.randomBytes(2).toString('hex')}`;
    if (attempt > 10) throw new Error('Could not generate a unique organization slug.');
  }
  return slug;
}

function generateInviteCode() {
  // e.g. "7F3K-9QXZ" — short, unambiguous, easy to read over the phone
  const raw = crypto.randomBytes(4).toString('hex').toUpperCase();
  return `${raw.slice(0, 4)}-${raw.slice(4)}`;
}

/* ── UNIT SCHEMA (existing, now organization-scoped) ─── */
const unitSchema = new mongoose.Schema({
  organization: { type: mongoose.Schema.Types.ObjectId, ref: 'Organization', required: true, index: true },
  name:      { type: String, required: true },
  price:     { type: Number, required: true },
  property:  { type: String, default: '' },
  tenant:    { type: String, default: '—' },
  // Links this unit to a real tenant account (User with role 'tenant') in
  // the same organization, instead of relying only on the free-text
  // `tenant` name above matching. Optional — null means no linked account
  // (e.g. tenant hasn't signed up yet, or the unit is vacant).
  tenantId:  { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
  floor:     { type: String, default: '—' },
  status:    { type: String, default: 'Vacant' },
  createdAt: { type: Date,   default: Date.now },
});

const Unit = mongoose.model('Product', unitSchema);

/* ── USER SCHEMA (now organization-scoped) ───────────── */
const userSchema = new mongoose.Schema({
  organization: { type: mongoose.Schema.Types.ObjectId, ref: 'Organization', required: true, index: true },
  firstName: { type: String, required: true },
  lastName:  { type: String, required: true },
  email:     { type: String, required: true, unique: true, lowercase: true, trim: true },
  phone:     { type: String, default: '' },
  role:      { type: String, required: true },
  password:  { type: String, required: true },
  avatar:    { type: String, default: '' },
  createdAt: { type: Date,   default: Date.now },
});
// NOTE: email stays globally unique (one email = one account = one
// organization) rather than unique-per-org. That keeps the existing
// login form (email + password + role, no org selector) working unchanged.
// If you later want the same email to belong to multiple agencies, switch
// this to a compound unique index on { email, organization } and add an
// org picker to the login screen.

const User = mongoose.model('User', userSchema);

/* ══════════════════════════════════════════════════════
   AUTH MIDDLEWARE
══════════════════════════════════════════════════════ */

// Verifies the Bearer token and attaches { id, role, organizationId } to req.user
function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;

  if (!token) {
    return res.status(401).json({ message: 'No token provided.' });
  }

  try {
    req.user = jwt.verify(token, JWT_SECRET); // { id, role, email, organizationId, iat, exp }
    if (!req.user.organizationId) {
      // Tokens issued before multi-tenancy was added won't carry an org —
      // force those sessions to re-login rather than silently leaking
      // cross-tenant data.
      return res.status(401).json({ message: 'Session out of date — please log in again.' });
    }
    next();
  } catch (err) {
    return res.status(401).json({ message: 'Invalid or expired token.' });
  }
}

// Restricts a route to specific roles. Use AFTER requireAuth.
function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ message: 'You do not have permission to perform this action.' });
    }
    next();
  };
}

// Shorthand for "scope this query to the caller's organization"
function orgScope(req, extra = {}) {
  return { organization: req.user.organizationId, ...extra };
}

/* ── ROLE GROUPS ──────────────────────────────────────
   These MUST match the exact role values used at signup
   (see auth.html's role dropdown). ─────────────────── */
const MANAGEMENT   = ['agency-director', 'property-manager'];
const FINANCE_VIEW  = ['agency-director', 'property-manager', 'finance-officer', 'auditor'];
const FINANCE_WRITE = ['agency-director', 'property-manager', 'finance-officer'];
const MAINT_WRITE  = ['agency-director', 'property-manager', 'maintenance-staff'];
const UNIT_WRITE   = ['agency-director', 'property-manager', 'leasing-agent'];

// Helper: sign a token for a given user document
function signToken(user) {
  return jwt.sign(
    { id: user._id, role: user.role, email: user.email, organizationId: user.organization },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRES }
  );
}

async function safeUserWithOrg(userDoc, orgDoc) {
  const { password: _, ...safeUser } = userDoc.toObject();
  safeUser.organizationId   = orgDoc._id;
  safeUser.organizationName = orgDoc.name;
  return safeUser;
}

/* ══════════════════════════════════════════════════════
   AUTH ROUTES
══════════════════════════════════════════════════════ */

// POST /auth/register — create new user AND either create a new
// organization ("agency") or join an existing one via invite code.
//
// Body:
//   orgAction: 'create' | 'join'
//   organizationName  — required when orgAction === 'create'
//   inviteCode        — required when orgAction === 'join'
//   firstName, lastName, email, phone, role, password — as before
//
// The person who creates a brand-new organization is always made its
// 'agency-director' (the org needs an owner) — the role dropdown is
// only consulted when joining an existing organization.
app.post('/auth/register', async (req, res) => {
  try {
    const { firstName, lastName, email, phone, role, password, orgAction, organizationName, inviteCode } = req.body;

    if (!firstName || !lastName || !email || !password) {
      return res.status(400).json({ message: 'All required fields must be filled.' });
    }
    if (password.length < 8) {
      return res.status(400).json({ message: 'Password must be at least 8 characters.' });
    }
    if (orgAction !== 'create' && orgAction !== 'join') {
      return res.status(400).json({ message: 'Please specify whether you are creating or joining an agency.' });
    }

    const existing = await User.findOne({ email: email.toLowerCase().trim() });
    if (existing) {
      return res.status(409).json({ message: 'An account with this email already exists.' });
    }

    let organization;
    let effectiveRole;

    if (orgAction === 'create') {
      if (!organizationName || !organizationName.trim()) {
        return res.status(400).json({ message: 'Please enter a name for your agency.' });
      }
      const slug = await generateUniqueSlug(organizationName);
      const code = generateInviteCode();
      organization = await new Organization({ name: organizationName.trim(), slug, inviteCode: code }).save();
      effectiveRole = 'agency-director'; // creator owns the new agency
    } else {
      if (!inviteCode || !inviteCode.trim()) {
        return res.status(400).json({ message: 'Please enter your agency\'s invite code.' });
      }
      if (!role) {
        return res.status(400).json({ message: 'Please select your role — it is required.' });
      }
      organization = await Organization.findOne({ inviteCode: inviteCode.trim().toUpperCase() });
      if (!organization) {
        return res.status(404).json({ message: 'That invite code doesn\'t match any agency. Double-check it with your team.' });
      }
      effectiveRole = role;
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const user = new User({
      organization: organization._id,
      firstName, lastName, email, phone,
      role: effectiveRole,
      password: hashedPassword,
    });
    const saved = await user.save();
    const token = signToken(saved);
    const safeUser = await safeUserWithOrg(saved, organization);

    // Only the org's management sees the invite code back — everyone else
    // just needs to know they successfully joined.
    const orgPayload = {
      id: organization._id,
      name: organization.name,
      ...(MANAGEMENT.includes(effectiveRole) ? { inviteCode: organization.inviteCode } : {}),
    };

    res.status(201).json({
      message: orgAction === 'create'
        ? `✅ Agency "${organization.name}" created! Share invite code ${organization.inviteCode} with your team.`
        : `✅ Account created — welcome to ${organization.name}!`,
      user: safeUser,
      organization: orgPayload,
      token,
    });

  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// POST /auth/login — sign in
app.post('/auth/login', async (req, res) => {
  try {
    const { email, password, role } = req.body;

    if (!email || !password || !role) {
      return res.status(400).json({ message: 'Email, password and role are required.' });
    }

    const user = await User.findOne({ email: email.toLowerCase().trim() });
    if (!user) {
      return res.status(401).json({ message: 'No account found with that email address.' });
    }

    const storedPassword = user.password;
    const isBcryptHash = typeof storedPassword === 'string' && storedPassword.startsWith('$2');
    let passwordMatches = false;

    if (isBcryptHash) {
      passwordMatches = await bcrypt.compare(password, storedPassword);
    } else if (storedPassword === password) {
      passwordMatches = true;
      user.password = await bcrypt.hash(password, 10);
      await user.save();
    }

    if (!passwordMatches) {
      return res.status(401).json({ message: 'Incorrect password. Please try again.' });
    }
    if (user.role !== role) {
      return res.status(401).json({ message: `This account is registered as "${user.role}", not "${role}".` });
    }

    const organization = await Organization.findById(user.organization);
    if (!organization) {
      return res.status(500).json({ message: 'Your account is not linked to a valid agency. Contact support.' });
    }

    const token = signToken(user);
    const safeUser = await safeUserWithOrg(user, organization);
    const orgPayload = {
      id: organization._id,
      name: organization.name,
      ...(MANAGEMENT.includes(user.role) ? { inviteCode: organization.inviteCode } : {}),
    };

    res.json({ message: '✅ Login successful!', user: safeUser, organization: orgPayload, token });

  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// GET /auth/users — get all users IN MY ORGANIZATION (management only)
app.get('/auth/users', requireAuth, requireRole(...MANAGEMENT), async (req, res) => {
  try {
    const users = await User.find(orgScope(req)).select('-password').sort({ createdAt: -1 });
    res.json(users);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// GET /auth/users/:id — get single user (must be in my organization)
app.get('/auth/users/:id', requireAuth, async (req, res) => {
  try {
    const user = await User.findOne(orgScope(req, { _id: req.params.id })).select('-password');
    if (!user) return res.status(404).json({ message: 'User not found' });
    res.json(user);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// PUT /auth/users/:id — update user profile (own record, or management within same org)
app.put('/auth/users/:id', requireAuth, async (req, res) => {
  try {
    const target = await User.findOne(orgScope(req, { _id: req.params.id }));
    if (!target) return res.status(404).json({ message: 'User not found' });

    const isSelf = req.user.id === req.params.id;
    const isPrivileged = MANAGEMENT.includes(req.user.role);
    if (!isSelf && !isPrivileged) {
      return res.status(403).json({ message: 'You can only update your own profile.' });
    }

    const { firstName, lastName, phone, avatar, password, role } = req.body;
    const updateData = { firstName, lastName, phone, avatar };
    if (role && isPrivileged) updateData.role = role;
    if (password && password.length >= 8) {
      updateData.password = await bcrypt.hash(password, 10);
    }

    const updated = await User.findByIdAndUpdate(req.params.id, updateData, { new: true }).select('-password');
    res.json({ message: '✅ Profile updated!', user: updated });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// DELETE /auth/users/:id — delete account (self, or management within same org)
app.delete('/auth/users/:id', requireAuth, async (req, res) => {
  try {
    const target = await User.findOne(orgScope(req, { _id: req.params.id }));
    if (!target) return res.status(404).json({ message: 'User not found' });

    const isSelf = req.user.id === req.params.id;
    const isPrivileged = MANAGEMENT.includes(req.user.role);
    if (!isSelf && !isPrivileged) {
      return res.status(403).json({ message: 'You do not have permission to delete this account.' });
    }

    await User.findByIdAndDelete(req.params.id);
    res.json({ message: '✅ Account deleted successfully.' });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

/* ══════════════════════════════════════════════════════
   ORGANIZATION ROUTES  (new)
══════════════════════════════════════════════════════ */

// GET /organizations/me — info about the caller's own agency
app.get('/organizations/me', requireAuth, async (req, res) => {
  try {
    const org = await Organization.findById(req.user.organizationId);
    if (!org) return res.status(404).json({ message: 'Organization not found' });

    const memberCount = await User.countDocuments(orgScope(req));
    const payload = { id: org._id, name: org.name, slug: org.slug, memberCount };
    if (MANAGEMENT.includes(req.user.role)) payload.inviteCode = org.inviteCode;

    res.json(payload);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// PUT /organizations/me — rename the agency and/or rotate its invite code (management only)
app.put('/organizations/me', requireAuth, requireRole(...MANAGEMENT), async (req, res) => {
  try {
    const org = await Organization.findById(req.user.organizationId);
    if (!org) return res.status(404).json({ message: 'Organization not found' });

    if (req.body.name && req.body.name.trim()) {
      org.name = req.body.name.trim();
    }
    if (req.body.regenerateInviteCode) {
      org.inviteCode = generateInviteCode();
    }
    await org.save();

    const memberCount = await User.countDocuments(orgScope(req));
    res.json({
      message: '✅ Agency settings updated!',
      id: org._id, name: org.name, slug: org.slug, inviteCode: org.inviteCode, memberCount,
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

/* ══════════════════════════════════════════════════════
   UNIT ROUTES  (organization-scoped)
══════════════════════════════════════════════════════ */

// Moved off '/' so the static frontend (index.html) can be served at the
// site root instead. The API health check now lives at /api/health.
app.get('/api/health', (req, res) => {
  res.json({ message: '✅ Multi-tenant Properties API running!' });
});

app.get('/products', requireAuth, async (req, res) => {
  try {
    if (req.user.role === 'tenant') {
      const me = await User.findById(req.user.id);
      if (!me) return res.status(404).json({ message: 'User not found' });
      const fullName = `${me.firstName} ${me.lastName}`.trim();

      const units = await Unit.find(orgScope(req)).sort({ createdAt: -1 });
      const redacted = units.map(u => {
        const obj = u.toObject();
        // Prefer the reliable tenantId link; fall back to name-matching
        // for older units that were assigned before tenantId existed.
        const isMine = obj.tenantId
          ? String(obj.tenantId) === String(me._id)
          : (obj.tenant && obj.tenant === fullName);
        if (obj.tenant && obj.tenant !== '—' && !isMine) {
          obj.tenant = obj.status === 'Vacant' ? '—' : 'Occupied';
        }
        return obj;
      });
      return res.json(redacted);
    }

    const units = await Unit.find(orgScope(req)).sort({ createdAt: -1 });
    res.json(units);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// Resolves req.body.tenantId (if present) to a real User in the caller's
// organization, and returns the fields that should be written to the Unit.
// - tenantId is a non-empty string  -> look up that user, auto-fill
//   `tenant` from their name, set `tenantId`. Throws if not found or not
//   in this org, so a bad id can't silently no-op.
// - tenantId is '', null, or absent -> leave tenantId untouched by this
//   helper (existing manual `tenant` text flow keeps working as before).
async function resolveTenantAssignment(req) {
  const { tenantId } = req.body;
  if (tenantId === undefined) return {}; // field not sent — don't touch it
  if (!tenantId) return { tenantId: null }; // explicitly cleared -> vacant

  const tenantUser = await User.findOne(orgScope(req, { _id: tenantId }));
  if (!tenantUser) {
    const err = new Error('Selected tenant account was not found in your organization.');
    err.status = 400;
    throw err;
  }
  return {
    tenantId: tenantUser._id,
    tenant: `${tenantUser.firstName} ${tenantUser.lastName}`.trim(),
  };
}

app.post('/products', requireAuth, requireRole(...UNIT_WRITE), async (req, res) => {
  try {
    const assignment = await resolveTenantAssignment(req);
    const unit = new Unit({
      organization: req.user.organizationId,
      name:     req.body.name,
      price:    req.body.price,
      property: req.body.property || '',
      tenant:   assignment.tenant || req.body.tenant || '—',
      tenantId: 'tenantId' in assignment ? assignment.tenantId : null,
      floor:    req.body.floor    || '—',
      status:   req.body.status   || 'Vacant',
    });
    const saved = await unit.save();
    res.status(201).json(saved);
  } catch (err) {
    res.status(err.status || 500).json({ message: err.message });
  }
});

app.put('/products/:id', requireAuth, requireRole(...UNIT_WRITE), async (req, res) => {
  try {
    const assignment = await resolveTenantAssignment(req);
    const updateData = {
      name: req.body.name, price: req.body.price, property: req.body.property,
      tenant: assignment.tenant || req.body.tenant, floor: req.body.floor, status: req.body.status,
    };
    if ('tenantId' in assignment) updateData.tenantId = assignment.tenantId;

    const updated = await Unit.findOneAndUpdate(
      orgScope(req, { _id: req.params.id }),
      updateData,
      { new: true }
    );
    if (!updated) return res.status(404).json({ message: 'Unit not found' });
    res.json(updated);
  } catch (err) {
    res.status(err.status || 500).json({ message: err.message });
  }
});

app.delete('/products/:id', requireAuth, requireRole(...UNIT_WRITE), async (req, res) => {
  try {
    const deleted = await Unit.findOneAndDelete(orgScope(req, { _id: req.params.id }));
    if (!deleted) return res.status(404).json({ message: 'Unit not found' });
    res.json({ message: '✅ Unit deleted successfully' });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

/* ── MAINTENANCE SCHEMA (organization-scoped) ────────── */
const maintenanceSchema = new mongoose.Schema({
  organization: { type: mongoose.Schema.Types.ObjectId, ref: 'Organization', required: true, index: true },
  title:       { type: String, required: true },
  category:    { type: String, default: '' },
  property:    { type: String, default: '' },
  unit:        { type: String, default: '' },
  priority:    { type: String, default: 'Medium' },
  status:      { type: String, default: 'Open' },
  assignedTo:  { type: String, default: '' },
  // Links this work order to a real maintenance-staff account, instead of
  // relying only on the free-text `assignedTo` name matching. Optional —
  // null means unassigned or assigned to someone without an account yet.
  assignedToId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
  description: { type: String, default: '' },
  createdAt:   { type: Date,   default: Date.now },
});

const Maintenance = mongoose.model('Maintenance', maintenanceSchema);

app.get('/maintenance', requireAuth, async (req, res) => {
  try {
    const orders = await Maintenance.find(orgScope(req)).sort({ createdAt: -1 });
    res.json(orders);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// Resolves req.body.assignedToId (if present) to a real User in the
// caller's organization, mirroring resolveTenantAssignment() for units.
async function resolveStaffAssignment(req) {
  const { assignedToId } = req.body;
  if (assignedToId === undefined) return {}; // field not sent — don't touch it
  if (!assignedToId) return { assignedToId: null }; // explicitly cleared -> unassigned

  const staffUser = await User.findOne(orgScope(req, { _id: assignedToId }));
  if (!staffUser) {
    const err = new Error('Selected staff account was not found in your organization.');
    err.status = 400;
    throw err;
  }
  return {
    assignedToId: staffUser._id,
    assignedTo: `${staffUser.firstName} ${staffUser.lastName}`.trim(),
  };
}

app.post('/maintenance', requireAuth, async (req, res) => {
  try {
    const assignment = await resolveStaffAssignment(req);
    const order = new Maintenance({
      organization: req.user.organizationId,
      title:       req.body.title,
      category:    req.body.category    || '',
      property:    req.body.property    || '',
      unit:        req.body.unit        || '',
      priority:    req.body.priority    || 'Medium',
      status:      req.body.status      || 'Open',
      assignedTo:  assignment.assignedTo || req.body.assignedTo || '',
      assignedToId: 'assignedToId' in assignment ? assignment.assignedToId : null,
      description: req.body.description || '',
    });
    const saved = await order.save();
    res.status(201).json(saved);
  } catch (err) {
    res.status(err.status || 500).json({ message: err.message });
  }
});

app.put('/maintenance/:id', requireAuth, requireRole(...MAINT_WRITE), async (req, res) => {
  try {
    const assignment = await resolveStaffAssignment(req);
    const updateData = {
      title:       req.body.title,
      category:    req.body.category,
      property:    req.body.property,
      unit:        req.body.unit,
      priority:    req.body.priority,
      status:      req.body.status,
      assignedTo:  assignment.assignedTo || req.body.assignedTo,
      description: req.body.description,
    };
    if ('assignedToId' in assignment) updateData.assignedToId = assignment.assignedToId;

    const updated = await Maintenance.findOneAndUpdate(
      orgScope(req, { _id: req.params.id }),
      updateData,
      { new: true }
    );
    if (!updated) return res.status(404).json({ message: 'Work order not found' });
    res.json(updated);
  } catch (err) {
    res.status(err.status || 500).json({ message: err.message });
  }
});

app.delete('/maintenance/:id', requireAuth, requireRole(...MAINT_WRITE), async (req, res) => {
  try {
    const deleted = await Maintenance.findOneAndDelete(orgScope(req, { _id: req.params.id }));
    if (!deleted) return res.status(404).json({ message: 'Work order not found' });
    res.json({ message: '✅ Work order deleted' });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

/* ── PAYMENT SCHEMA (organization-scoped) ────────────── */
const paymentSchema = new mongoose.Schema({
  organization: { type: mongoose.Schema.Types.ObjectId, ref: 'Organization', required: true, index: true },
  tenant:    { type: String, required: true },
  tenantId:  { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
  property:  { type: String, default: '' },
  unit:      { type: String, default: '' },
  amount:    { type: Number, required: true },
  type:      { type: String, default: 'Rent' },
  status:    { type: String, default: 'Paid' },
  method:    { type: String, default: 'M-Pesa' },
  date:      { type: Date,   default: Date.now },
  reference: { type: String, default: '' },
  createdAt: { type: Date,   default: Date.now },
});

const Payment = mongoose.model('Payment', paymentSchema);

app.get('/payments', requireAuth, async (req, res) => {
  try {
    let query = orgScope(req);

    if (req.user.role === 'tenant') {
      const me = await User.findById(req.user.id);
      if (!me) return res.status(404).json({ message: 'User not found' });
      const fullName = `${me.firstName} ${me.lastName}`.trim();

      query = orgScope(req, {
        $or: [
          { tenantId: me._id },
          { tenantId: null, tenant: fullName },
        ],
      });
    } else if (!FINANCE_VIEW.includes(req.user.role)) {
      return res.status(403).json({ message: 'You do not have permission to view payment records.' });
    }

    const payments = await Payment.find(query).sort({ createdAt: -1 });
    res.json(payments);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post('/payments', requireAuth, requireRole(...FINANCE_WRITE), async (req, res) => {
  try {
    let tenantName = req.body.tenant;
    let tenantId   = req.body.tenantId || null;

    if (tenantId) {
      // Must be a tenant that belongs to the same organization
      const tenantUser = await User.findOne(orgScope(req, { _id: tenantId }));
      if (!tenantUser) {
        return res.status(400).json({ message: 'Selected tenant account was not found.' });
      }
      tenantName = `${tenantUser.firstName} ${tenantUser.lastName}`.trim();
    }
    if (!tenantName) {
      return res.status(400).json({ message: 'A tenant name or tenantId is required.' });
    }

    const payment = new Payment({
      organization: req.user.organizationId,
      tenant:    tenantName,
      tenantId:  tenantId,
      property:  req.body.property  || '',
      unit:      req.body.unit      || '',
      amount:    req.body.amount,
      type:      req.body.type      || 'Rent',
      status:    req.body.status    || 'Paid',
      method:    req.body.method    || 'M-Pesa',
      date:      req.body.date      || new Date(),
      reference: req.body.reference || '',
    });
    const saved = await payment.save();
    res.status(201).json(saved);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.put('/payments/:id', requireAuth, requireRole(...FINANCE_WRITE), async (req, res) => {
  try {
    let tenantName = req.body.tenant;
    let tenantId   = req.body.tenantId;

    if (tenantId) {
      const tenantUser = await User.findOne(orgScope(req, { _id: tenantId }));
      if (!tenantUser) {
        return res.status(400).json({ message: 'Selected tenant account was not found.' });
      }
      tenantName = `${tenantUser.firstName} ${tenantUser.lastName}`.trim();
    }

    const updateData = {
      tenant:    tenantName,
      property:  req.body.property,
      unit:      req.body.unit,
      amount:    req.body.amount,
      type:      req.body.type,
      status:    req.body.status,
      method:    req.body.method,
      date:      req.body.date,
      reference: req.body.reference,
    };
    if (tenantId !== undefined) updateData.tenantId = tenantId;

    const updated = await Payment.findOneAndUpdate(
      orgScope(req, { _id: req.params.id }),
      updateData,
      { new: true }
    );
    if (!updated) return res.status(404).json({ message: 'Payment not found' });
    res.json(updated);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.delete('/payments/:id', requireAuth, requireRole(...FINANCE_WRITE), async (req, res) => {
  try {
    const deleted = await Payment.findOneAndDelete(orgScope(req, { _id: req.params.id }));
    if (!deleted) return res.status(404).json({ message: 'Payment not found' });
    res.json({ message: '✅ Payment deleted successfully' });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.use((req, res) => {
  res.status(404).json({ message: 'Route not found' });
});

/* ── CONNECT & START ─────────────────────────────────── */
// Most hosting platforms (Render, Railway, Fly.io, etc.) assign a port via
// process.env.PORT and won't work if the port is hard-coded — this falls
// back to 3000 for local development, unchanged from before.
const PORT = process.env.PORT || 3000;
mongoose.connect(process.env.MONGO_URI)
  .then(() => {
    console.log('✅ Connected to MongoDB');
    console.log('📦 Using database:', mongoose.connection.db.databaseName);
    app.listen(PORT, () => {
      console.log(`✅ Server running on port ${PORT}`);
    });
  })
  .catch(err => console.error('❌ MongoDB error:', err.message));