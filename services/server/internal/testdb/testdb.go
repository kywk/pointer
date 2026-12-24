// Package testdb gives each test its own copy of a migrated PostgreSQL database.
package testdb

import (
	"context"
	"crypto/rand"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// New copies the database named by TEST_TEMPLATE on the server that the usual
// PG variables select. Without that variable the test is skipped. The
// acceptance script always sets it. With APP_PGUSER the test has only the rights
// of the service, and the usual variables name who creates the copy.
func New(t *testing.T) *pgxpool.Pool {
	t.Helper()
	template := os.Getenv("TEST_TEMPLATE")
	if template == "" {
		t.Skip("TEST_TEMPLATE is not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, "dbname=postgres")
	if err != nil {
		t.Fatal(err)
	}
	name := "test_" + strings.ToLower(rand.Text()[:16])
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+name+" TEMPLATE "+pgx.Identifier{template}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	config, err := pgxpool.ParseConfig("dbname=" + name)
	if err != nil {
		t.Fatal(err)
	}
	if user := os.Getenv("APP_PGUSER"); user != "" {
		config.ConnConfig.User, config.ConnConfig.Password = user, os.Getenv("APP_PGPASSWORD")
	}
	db, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Close()
		if _, err := admin.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
		admin.Close(ctx)
	})
	// A clone of the template would count as a restored copy.
	Exec(t, db, "UPDATE installation SET database=present_database()")
	return db
}

// Value reads one value and fails the test when the query does.
func Value[T any](t *testing.T, db *pgxpool.Pool, query string, args ...any) (v T) {
	t.Helper()
	if err := db.QueryRow(context.Background(), query, args...).Scan(&v); err != nil {
		t.Fatalf("%v in %s", err, query)
	}
	return v
}

func Exec(t *testing.T, db *pgxpool.Pool, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(context.Background(), query, args...); err != nil {
		t.Fatalf("%v in %s", err, query)
	}
}
