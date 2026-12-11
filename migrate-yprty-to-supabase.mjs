
import 'dotenv/config';
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { createClient } from '@supabase/supabase-js';

const databasePath =
  process.env.SQLITE_BACKUP_PATH || './yprty_consolidated_backup.db';

const supabaseUrl = process.env.SUPABASE_URL;
const supabaseSecretKey = process.env.SUPABASE_SECRET_KEY;

if (!supabaseUrl || !supabaseSecretKey) {
  throw new Error('Missing Supabase environment variables in .env');
}

if (!fs.existsSync(databasePath)) {
  throw new Error(`SQLite backup not found: ${path.resolve(databasePath)}`);
}

const supabase = createClient(supabaseUrl, supabaseSecretKey, {
  auth: {
    autoRefreshToken: false,
    persistSession: false,
  },
});

const db = new DatabaseSync(databasePath, { readOnly: true });

function check(result, label) {
  if (result.error) {
    throw new Error(`${label}: ${result.error.message}`);
  }
  return result.data;
}

function getExtension(mime) {
  if (mime === 'image/png') return 'png';
  if (mime === 'image/webp') return 'webp';
  return 'jpg';
}

async function main() {
  const artworks = db.prepare(`
    SELECT id, title, set_name, price_type, aspect,
           color1, color2, description, mime_type,
           image_blob, created_at
    FROM artworks ORDER BY id ASC
  `).all();

  const admins = db.prepare(
    'SELECT key, value FROM admin_settings'
  ).all();

  const metrics = db.prepare(
    'SELECT key, count FROM site_metrics'
  ).all();

  const states = db.prepare(
    'SELECT key, value FROM site_state'
  ).all();

  console.log('SQLite data found:');
  console.log('Artworks:', artworks.length);
  console.log('Admin settings:', admins.length);
  console.log('Visitor metrics:', metrics.length);
  console.log('Website settings:', states.length);

  for (const row of artworks) {
    const imagePath = `${row.id}.${getExtension(row.mime_type)}`;

    const upload = await supabase.storage
      .from('artworks')
      .upload(imagePath, Buffer.from(row.image_blob), {
        contentType: row.mime_type,
        upsert: true,
        cacheControl: '31536000',
      });

    if (upload.error) {
      throw new Error(
        `Image upload failed for artwork ${row.id}: ${upload.error.message}`
      );
    }

    const artwork = {
      id: row.id,
      title: row.title,
      set_name: row.set_name,
      price_type: row.price_type,
      aspect: row.aspect,
      color1: row.color1,
      color2: row.color2,
      description: row.description,
      mime_type: row.mime_type,
      image_path: imagePath,
      created_at: row.created_at,
    };

    const result = await supabase
      .from('artworks')
      .upsert(artwork, { onConflict: 'id' });

    check(result, `Artwork ${row.id} migration failed`);

    console.log(`Artwork migrated: ${row.id} - ${row.title}`);
  }

  if (admins.length) {
    const result = await supabase
      .from('admin_settings')
      .upsert(admins, { onConflict: 'key' });

    check(result, 'Admin settings migration failed');
    console.log('Admin settings migrated.');
  }

  if (metrics.length) {
    const result = await supabase
      .from('site_metrics')
      .upsert(metrics, { onConflict: 'key' });

    check(result, 'Visitor metrics migration failed');
    console.log('Visitor metrics migrated.');
  }

  if (states.length) {
    const result = await supabase
      .from('site_state')
      .upsert(states, { onConflict: 'key' });

    check(result, 'Website settings migration failed');
    console.log('Website settings migrated.');
  }

  console.log('\nMigration completed successfully!');
  console.log('SQLite backup was not modified.');
}

main()
  .catch((error) => {
    console.error('\nMigration failed:', error.message);
    process.exitCode = 1;
  })
  .finally(() => db.close());
