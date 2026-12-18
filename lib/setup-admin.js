const bcrypt = require('bcryptjs');

async function setupAdminUser(email, password) {
  const User = require('../models/User');

  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    const username = email.split('@')[0];

    const [user, created] = await User.upsert({
      email,
      passwordHash: hashedPassword,
      role: 'admin',
      name: username,
    }, {
      conflictFields: ['email'],
    });

    if (created) {
      console.log(`  ✓ Admin user created: ${email}`);
    } else {
      console.log(`  ✓ Admin user updated: ${email}`);
    }

    return user;
  } catch (error) {
    console.warn(`  ⚠ Could not setup admin user: ${error.message}`);
    return null;
  }
}

module.exports = setupAdminUser;
