package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type Login struct {
	HashedPassword string
	SessionToken   string
	CSRFToken      string
}

// DB
var users = map[string]Login{}

func main() {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", health)
	mux.HandleFunc("POST /register", register)
	mux.HandleFunc("POST /login", login)
	mux.HandleFunc("DELETE /logout", logout)
	mux.HandleFunc("POST /protected", protected)

	server := http.Server{
		Addr:    "localhost:8080",
		Handler: mux,
	}

	log.Println("Server is listening...")
	server.ListenAndServe()
}

// Health check handler
func health(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte("The server is up and running"))
}

// Haldlers
func register(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		log.Println("Method not allowed")
		http.Error(w, "Method not allowed", http.StatusBadRequest)
		return
	}
	username := r.FormValue("username")
	password := r.FormValue("password")

	if len(username) < 8 || len(password) < 8 {
		log.Println("Invalid username/password")
		http.Error(w, "Invalid username/password", http.StatusBadRequest)
		return
	}

	if _, ok := users[username]; ok {
		log.Println("User already exists")
		http.Error(w, "User already exists", http.StatusBadRequest)
		return
	}

	hashedPassword, err := hashPassword(password)
	if err != nil {
		log.Println(err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	users[username] = Login{
		HashedPassword: hashedPassword,
	}

	log.Println("User created successfully!")

	w.Write([]byte("User created successfully"))
}
func login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		log.Println("Method not allowed")
		http.Error(w, "Method not allowed", http.StatusBadRequest)
		return
	}
	username := r.FormValue("username")
	password := r.FormValue("password")

	user, ok := users[username]
	if !ok || !checkPasswordHash(password, user.HashedPassword) {
		log.Println("Invalid username/password")
		http.Error(w, "Invalid username/password", http.StatusBadRequest)
		return
	}

	session_token, err := generateToken(32)
	if err != nil {
		log.Println("Failed to generate session token")
		http.Error(w, "Failed to generate session token", http.StatusInternalServerError)
		return
	}

	csrf_token, err := generateToken(32)
	if err != nil {
		log.Println("Failed to generate csrf token")
		http.Error(w, "Failed to generate csrf token", http.StatusInternalServerError)
		return
	}

	// Set session cookie
	http.SetCookie(w, &http.Cookie{
		Name:     "session_token",
		Value:    session_token,
		Expires:  time.Now().Add(24 * time.Hour),
		HttpOnly: true,
		Secure:   true,
	})

	// Set CSRF cookie
	http.SetCookie(w, &http.Cookie{
		Name:     "csrf_token",
		Value:    csrf_token,
		Expires:  time.Now().Add(24 * time.Hour),
		HttpOnly: false,
	})

	// Store tokens in db
	user.SessionToken = session_token
	user.CSRFToken = csrf_token
	users[username] = user

	log.Println("Logged in successfully")

	w.Write([]byte("Logged in successfully"))

}
func logout(w http.ResponseWriter, r *http.Request) {
	if err := authorize(r); err != nil {
		log.Println(err)
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}

	// Clear Cookies
	http.SetCookie(w, &http.Cookie{
		Name:     "session_token",
		Value:    "",
		Expires:  time.Now().Add(-time.Hour),
		HttpOnly: true,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     "csrf_token",
		Value:    "",
		Expires:  time.Now().Add(-time.Hour),
		HttpOnly: false,
	})

	// Clear from db
	username := r.FormValue("username")
	user, _ := users[username]
	user.SessionToken = ""
	user.CSRFToken = ""
	users[username] = user

	w.Write([]byte("Logged out successfully"))
}
func protected(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		log.Println("Method not allowed")
		http.Error(w, "Method not allowed", http.StatusBadRequest)
		return
	}

	if err := authorize(r); err != nil {
		log.Println(err)
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}

	w.Write([]byte("This is a protected route."))
}

// Hash password
func hashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), 10)
	if err != nil {
		return "", err
	}

	return string(bytes), nil
}

// Check password hash
func checkPasswordHash(password string, hash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	return err == nil
}

// Generate token
func generateToken(length int) (string, error) {
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}

	return base64.URLEncoding.EncodeToString(bytes), nil

}

// Authorize request
func authorize(r *http.Request) error {
	var authError error = errors.New("Unauthorize")

	username := r.FormValue("username")
	user, ok := users[username]
	if !ok {
		return authError
	}

	// Get the session token from the cookie
	st, err := r.Cookie("session_token")
	if err != nil || st.Value == "" || st.Value != user.SessionToken {
		return authError
	}

	// Get CSRF token from the header
	csrf_token := r.Header.Get("X-CSRF-Token")
	if csrf_token != user.CSRFToken || csrf_token == "" {
		return authError
	}

	return nil
}
