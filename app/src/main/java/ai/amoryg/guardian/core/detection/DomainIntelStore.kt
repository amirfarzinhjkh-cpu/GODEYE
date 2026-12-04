package ai.amoryg.guardian.core.detection

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper

/**
 * On-device, indexed store for feed-derived candidates.
 * Feed records remain candidates and never become active blocks automatically.
 */
class DomainIntelStore(context: Context) : SQLiteOpenHelper(
    context.applicationContext,
    "guardian_domain_intel.db",
    null,
    DATABASE_VERSION
) {
    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """CREATE TABLE candidates (
                host TEXT NOT NULL,
                source TEXT NOT NULL,
                category TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY(host, source)
            )""".trimIndent()
        )
        db.execSQL("CREATE INDEX idx_candidates_category_host ON candidates(category, host)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        // Future schema migrations are intentionally explicit.
    }

    fun replaceSource(source: String, category: String, hosts: Collection<String>, updatedAt: Long = System.currentTimeMillis()) {
        val db = writableDatabase
        db.beginTransaction()
        try {
            db.delete("candidates", "source = ?", arrayOf(source))
            val values = ContentValues()
            hosts.forEach { raw ->
                val host = ai.amoryg.guardian.core.policy.DomainRecord.normalizeHost(raw) ?: return@forEach
                values.clear()
                values.put("host", host)
                values.put("source", source)
                values.put("category", category)
                values.put("updated_at", updatedAt)
                db.insertWithOnConflict("candidates", null, values, SQLiteDatabase.CONFLICT_REPLACE)
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    fun isGamblingCandidate(host: String): Boolean {
        val normalized = ai.amoryg.guardian.core.policy.DomainRecord.normalizeHost(host) ?: return false
        val labels = normalized.split('.')
        val suffixes = labels.indices.map { start -> labels.drop(start).joinToString(".") }
        val placeholders = suffixes.joinToString(",") { "?" }
        return readableDatabase.rawQuery(
            "SELECT 1 FROM candidates WHERE category = 'gambling' AND host IN ($placeholders) LIMIT 1",
            suffixes.toTypedArray()
        ).use { cursor -> cursor.moveToFirst() }
    }

    fun countGamblingCandidates(): Int {
        readableDatabase.rawQuery(
            "SELECT COUNT(DISTINCT host) FROM candidates WHERE category = 'gambling'",
            null
        ).use { cursor ->
            return if (cursor.moveToFirst()) cursor.getInt(0) else 0
        }
    }

    fun sourceCounts(): Map<String, Int> {
        val result = linkedMapOf<String, Int>()
        readableDatabase.rawQuery(
            "SELECT source, COUNT(DISTINCT host) FROM candidates WHERE category = 'gambling' GROUP BY source ORDER BY source",
            null
        ).use { cursor ->
            while (cursor.moveToNext()) result[cursor.getString(0)] = cursor.getInt(1)
        }
        return result
    }

    companion object {
        private const val DATABASE_VERSION = 1
    }
}
