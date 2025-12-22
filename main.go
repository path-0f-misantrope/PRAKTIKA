package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Константы для ролей
const (
	RoleClient  = "Клиент"
	RoleManager = "Менеджер"
	RoleMaster  = "Мастер"
)

// Ключ для хранения пользователя в контексте
type contextKey string

const userContextKey contextKey = "user"

// Секретный ключ для JWT
var jwtSecret = []byte("my-secret-key-change-me-in-production")

// Структура для JWT Claims
type Claims struct {
	UserID int    `json:"user_id"`
	Type   string `json:"type"`
	jwt.RegisteredClaims
}

// ============ МОДЕЛИ ============

type User struct {
	UserID   int    `json:"user_id"`
	FIO      string `json:"fio"`
	Phone    string `json:"phone"`
	Login    string `json:"login"`
	Password string `json:"password,omitempty"` // omitempty - не выводить в JSON
	Type     string `json:"type"`
}

type Request struct {
	RequestID          int        `json:"request_id"`
	StartDate          time.Time  `json:"start_date"`
	ClimateTechType    string     `json:"climate_tech_type"`
	ClimateTechModel   string     `json:"climate_tech_model"`
	ProblemDescription string     `json:"problem_description"`
	RequestStatus      string     `json:"request_status"`
	CompletionDate     *time.Time `json:"completion_date"`
	RepairParts        *string    `json:"repair_parts"`
	ManagerComment     *string    `json:"manager_comment"`
	MasterID           *int       `json:"master_id"`
	ClientID           int        `json:"client_id"`
	// Дополнительные поля из JOIN
	ClientName  string  `json:"client_name,omitempty"`
	ClientPhone string  `json:"client_phone,omitempty"`
	MasterName  *string `json:"master_name,omitempty"`
	MasterPhone *string `json:"master_phone,omitempty"`
}

type LoginRequest struct {
	Login    string `json:"login" binding:"required"`
	Password string `json:"password" binding:"required"`
}

type CreateRequestInput struct {
	ClimateTechType    string `json:"climate_tech_type" binding:"required"`
	ClimateTechModel   string `json:"climate_tech_model" binding:"required"`
	ProblemDescription string `json:"problem_description" binding:"required"`
	ClientID           int    `json:"client_id"` // Устанавливается автоматически из текущего пользователя
}

type UpdateRequestInput struct {
	ClimateTechType    *string `json:"climate_tech_type"`
	ClimateTechModel   *string `json:"climate_tech_model"`
	ProblemDescription *string `json:"problem_description"`
	RequestStatus      *string `json:"request_status"`
	RepairParts        *string `json:"repair_parts"`
	ManagerComment     *string `json:"manager_comment"`
}

type AssignMasterInput struct {
	MasterID int `json:"master_id" binding:"required"`
}

// ============ СЛОЙ БД ============

// Авторизация пользователя
func AuthenticateUser(ctx context.Context, pool *pgxpool.Pool, login, password string) (*User, error) {
	query := `
		SELECT user_id, fio, phone, login, type 
		FROM users 
		WHERE login = $1 AND password = $2
	`

	var user User
	err := pool.QueryRow(ctx, query, login, password).Scan(
		&user.UserID,
		&user.FIO,
		&user.Phone,
		&user.Login,
		&user.Type,
	)

	if err == pgx.ErrNoRows {
		return nil, fmt.Errorf("неверный логин или пароль")
	}
	if err != nil {
		return nil, err
	}

	return &user, nil
}

// Генерация JWT токена
func GenerateToken(user User) (string, error) {
	expirationTime := time.Now().Add(24 * time.Hour)
	claims := &Claims{
		UserID: user.UserID,
		Type:   user.Type,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expirationTime),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(jwtSecret)
}

// Получить все заявки с полной информацией (с учетом роли пользователя)
func GetAllRequests(ctx context.Context, pool *pgxpool.Pool, user *User) ([]Request, error) {
	var query string
	var args []interface{}

	// Фильтрация в зависимости от роли
	if user.Type == RoleClient {
		// Клиент видит только свои заявки
		query = `
			SELECT 
				r.request_id,
				r.start_date,
				r.climate_tech_type,
				r.climate_tech_model,
				r.problem_description,
				r.request_status,
				r.completion_date,
				r.repair_parts,
				NULL as manager_comment,  -- Клиент не видит комментарий менеджера
				r.master_id,
				r.client_id,
				c.fio as client_name,
				c.phone as client_phone,
				m.fio as master_name,
				m.phone as master_phone
			FROM requests r
			JOIN users c ON r.client_id = c.user_id
			LEFT JOIN users m ON r.master_id = m.user_id
			WHERE r.client_id = $1
			ORDER BY r.start_date DESC
		`
		args = []interface{}{user.UserID}
	} else if user.Type == RoleMaster {
		// Мастер видит только назначенные ему заявки
		query = `
			SELECT 
				r.request_id,
				r.start_date,
				r.climate_tech_type,
				r.climate_tech_model,
				r.problem_description,
				r.request_status,
				r.completion_date,
				r.repair_parts,
				r.manager_comment,
				r.master_id,
				r.client_id,
				c.fio as client_name,
				c.phone as client_phone,
				m.fio as master_name,
				m.phone as master_phone
			FROM requests r
			JOIN users c ON r.client_id = c.user_id
			LEFT JOIN users m ON r.master_id = m.user_id
			WHERE r.master_id = $1
			ORDER BY r.start_date DESC
		`
		args = []interface{}{user.UserID}
	} else {
		// Менеджер видит все заявки
		query = `
			SELECT 
				r.request_id,
				r.start_date,
				r.climate_tech_type,
				r.climate_tech_model,
				r.problem_description,
				r.request_status,
				r.completion_date,
				r.repair_parts,
				r.manager_comment,
				r.master_id,
				r.client_id,
				c.fio as client_name,
				c.phone as client_phone,
				m.fio as master_name,
				m.phone as master_phone
			FROM requests r
			JOIN users c ON r.client_id = c.user_id
			LEFT JOIN users m ON r.master_id = m.user_id
			ORDER BY r.start_date DESC
		`
		args = []interface{}{}
	}

	rows, err := pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var requests []Request
	for rows.Next() {
		var r Request
		err := rows.Scan(
			&r.RequestID,
			&r.StartDate,
			&r.ClimateTechType,
			&r.ClimateTechModel,
			&r.ProblemDescription,
			&r.RequestStatus,
			&r.CompletionDate,
			&r.RepairParts,
			&r.ManagerComment,
			&r.MasterID,
			&r.ClientID,
			&r.ClientName,
			&r.ClientPhone,
			&r.MasterName,
			&r.MasterPhone,
		)
		if err != nil {
			return nil, err
		}
		requests = append(requests, r)
	}

	return requests, nil
}

// Получить заявку по ID (с учетом роли пользователя)
func GetRequestByID(ctx context.Context, pool *pgxpool.Pool, id int, user *User) (*Request, error) {
	var query string
	var args []interface{}

	// Фильтрация в зависимости от роли
	if user.Type == RoleClient {
		// Клиент видит только свои заявки и не видит manager_comment
		query = `
			SELECT 
				r.request_id,
				r.start_date,
				r.climate_tech_type,
				r.climate_tech_model,
				r.problem_description,
				r.request_status,
				r.completion_date,
				r.repair_parts,
				NULL as manager_comment,
				r.master_id,
				r.client_id,
				c.fio as client_name,
				c.phone as client_phone,
				m.fio as master_name,
				m.phone as master_phone
			FROM requests r
			JOIN users c ON r.client_id = c.user_id
			LEFT JOIN users m ON r.master_id = m.user_id
			WHERE r.request_id = $1 AND r.client_id = $2
		`
		args = []interface{}{id, user.UserID}
	} else if user.Type == RoleMaster {
		// Мастер видит только назначенные ему заявки
		query = `
			SELECT 
				r.request_id,
				r.start_date,
				r.climate_tech_type,
				r.climate_tech_model,
				r.problem_description,
				r.request_status,
				r.completion_date,
				r.repair_parts,
				r.manager_comment,
				r.master_id,
				r.client_id,
				c.fio as client_name,
				c.phone as client_phone,
				m.fio as master_name,
				m.phone as master_phone
			FROM requests r
			JOIN users c ON r.client_id = c.user_id
			LEFT JOIN users m ON r.master_id = m.user_id
			WHERE r.request_id = $1 AND r.master_id = $2
		`
		args = []interface{}{id, user.UserID}
	} else {
		// Менеджер видит все заявки
		query = `
			SELECT 
				r.request_id,
				r.start_date,
				r.climate_tech_type,
				r.climate_tech_model,
				r.problem_description,
				r.request_status,
				r.completion_date,
				r.repair_parts,
				r.manager_comment,
				r.master_id,
				r.client_id,
				c.fio as client_name,
				c.phone as client_phone,
				m.fio as master_name,
				m.phone as master_phone
			FROM requests r
			JOIN users c ON r.client_id = c.user_id
			LEFT JOIN users m ON r.master_id = m.user_id
			WHERE r.request_id = $1
		`
		args = []interface{}{id}
	}

	var r Request
	err := pool.QueryRow(ctx, query, args...).Scan(
		&r.RequestID,
		&r.StartDate,
		&r.ClimateTechType,
		&r.ClimateTechModel,
		&r.ProblemDescription,
		&r.RequestStatus,
		&r.CompletionDate,
		&r.RepairParts,
		&r.ManagerComment,
		&r.MasterID,
		&r.ClientID,
		&r.ClientName,
		&r.ClientPhone,
		&r.MasterName,
		&r.MasterPhone,
	)

	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &r, nil
}

// Создать новую заявку
func CreateRequest(ctx context.Context, pool *pgxpool.Pool, input CreateRequestInput) (int, error) {
	query := `
		INSERT INTO requests (
			start_date, 
			climate_tech_type, 
			climate_tech_model, 
			problem_description, 
			request_status,
			client_id
		) VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING request_id
	`

	var requestID int
	err := pool.QueryRow(ctx, query,
		time.Now(),
		input.ClimateTechType,
		input.ClimateTechModel,
		input.ProblemDescription,
		"Новая заявка",
		input.ClientID,
	).Scan(&requestID)

	return requestID, err
}

// Обновить заявку (с проверкой прав доступа)
func UpdateRequest(ctx context.Context, pool *pgxpool.Pool, id int, input UpdateRequestInput, user *User) error {
	// Сначала проверяем права доступа
	var clientID int
	var masterID *int
	err := pool.QueryRow(ctx,
		"SELECT client_id, master_id FROM requests WHERE request_id = $1",
		id,
	).Scan(&clientID, &masterID)

	if err == pgx.ErrNoRows {
		return fmt.Errorf("заявка с ID %d не найдена", id)
	}
	if err != nil {
		return err
	}

	// Проверка прав доступа
	if user.Type == RoleClient {
		// Клиент может редактировать только свои заявки
		if clientID != user.UserID {
			return fmt.Errorf("нет доступа к редактированию этой заявки")
		}
		// Клиент не может редактировать manager_comment и request_status
		if input.ManagerComment != nil {
			return fmt.Errorf("клиент не может редактировать комментарий менеджера")
		}
		if input.RequestStatus != nil {
			return fmt.Errorf("клиент не может изменять статус заявки")
		}
	} else if user.Type == RoleMaster {
		// Мастер может редактировать только назначенные ему заявки
		if masterID == nil || *masterID != user.UserID {
			return fmt.Errorf("нет доступа к редактированию этой заявки")
		}
		// Мастер не может редактировать manager_comment
		if input.ManagerComment != nil {
			return fmt.Errorf("мастер не может редактировать комментарий менеджера")
		}
	}
	// Менеджер может редактировать все заявки

	// Динамически строим UPDATE запрос только для переданных полей
	query := "UPDATE requests SET "
	params := []interface{}{}
	paramIndex := 1

	if input.ClimateTechType != nil {
		query += fmt.Sprintf("climate_tech_type = $%d, ", paramIndex)
		params = append(params, *input.ClimateTechType)
		paramIndex++
	}
	if input.ClimateTechModel != nil {
		query += fmt.Sprintf("climate_tech_model = $%d, ", paramIndex)
		params = append(params, *input.ClimateTechModel)
		paramIndex++
	}
	if input.ProblemDescription != nil {
		query += fmt.Sprintf("problem_description = $%d, ", paramIndex)
		params = append(params, *input.ProblemDescription)
		paramIndex++
	}
	if input.RequestStatus != nil {
		query += fmt.Sprintf("request_status = $%d, ", paramIndex)
		params = append(params, *input.RequestStatus)
		paramIndex++
	}
	if input.RepairParts != nil {
		query += fmt.Sprintf("repair_parts = $%d, ", paramIndex)
		params = append(params, *input.RepairParts)
		paramIndex++
	}
	if input.ManagerComment != nil {
		query += fmt.Sprintf("manager_comment = $%d, ", paramIndex)
		params = append(params, *input.ManagerComment)
		paramIndex++
	}

	// Убираем последнюю запятую
	if len(params) > 0 {
		query = query[:len(query)-2]
	}

	// Добавляем WHERE
	query += fmt.Sprintf(" WHERE request_id = $%d", paramIndex)
	params = append(params, id)

	result, err := pool.Exec(ctx, query, params...)
	if err != nil {
		return err
	}

	if result.RowsAffected() == 0 {
		return fmt.Errorf("заявка с ID %d не найдена", id)
	}

	return nil
}

// Назначить мастера на заявку
func AssignMasterToRequest(ctx context.Context, pool *pgxpool.Pool, requestID, masterID int) error {
	// Проверяем что пользователь является мастером
	var userType string
	err := pool.QueryRow(ctx,
		"SELECT type FROM users WHERE user_id = $1",
		masterID,
	).Scan(&userType)

	if err == pgx.ErrNoRows {
		return fmt.Errorf("пользователь с ID %d не найден", masterID)
	}
	if err != nil {
		return err
	}
	if userType != "Мастер" {
		return fmt.Errorf("пользователь с ID %d не является мастером", masterID)
	}

	// Назначаем мастера
	query := `
		UPDATE requests 
		SET master_id = $1,
		    request_status = CASE 
		        WHEN request_status = 'Новая заявка' THEN 'В процессе ремонта'
		        ELSE request_status
		    END
		WHERE request_id = $2
	`

	result, err := pool.Exec(ctx, query, masterID, requestID)
	if err != nil {
		return err
	}

	if result.RowsAffected() == 0 {
		return fmt.Errorf("заявка с ID %d не найдена", requestID)
	}

	return nil
}

// Получить всех мастеров
func GetAllMasters(ctx context.Context, pool *pgxpool.Pool) ([]User, error) {
	query := `
		SELECT user_id, fio, phone, login, type 
		FROM users 
		WHERE type = 'Мастер'
		ORDER BY fio
	`

	rows, err := pool.Query(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var masters []User
	for rows.Next() {
		var u User
		err := rows.Scan(&u.UserID, &u.FIO, &u.Phone, &u.Login, &u.Type)
		if err != nil {
			return nil, err
		}
		masters = append(masters, u)
	}

	return masters, nil
}

// ============ СТАТИСТИКА ============

type Statistics struct {
	CompletedRequests     int               `json:"completed_requests"`
	AverageCompletionTime float64           `json:"average_completion_days"`
	ProblemTypeStats      []ProblemTypeStat `json:"problem_type_stats"`
	TechTypeStats         []TechTypeStat    `json:"tech_type_stats"`
	MasterStats           []MasterStat      `json:"master_stats"`
}

type ProblemTypeStat struct {
	ProblemType string  `json:"problem_type"`
	Count       int     `json:"count"`
	Percentage  float64 `json:"percentage"`
}

type TechTypeStat struct {
	TechType   string  `json:"tech_type"`
	Count      int     `json:"count"`
	Percentage float64 `json:"percentage"`
}

type MasterStat struct {
	MasterID           int     `json:"master_id"`
	MasterName         string  `json:"master_name"`
	CompletedRequests  int     `json:"completed_requests"`
	InProgressRequests int     `json:"in_progress_requests"`
	AverageTime        float64 `json:"average_completion_days"`
}

// Получить общую статистику
func GetStatistics(ctx context.Context, pool *pgxpool.Pool) (*Statistics, error) {
	stats := &Statistics{}

	// 1. Количество выполненных заявок
	err := pool.QueryRow(ctx, `
		SELECT COUNT(*) 
		FROM requests 
		WHERE request_status = 'Выполнена'
	`).Scan(&stats.CompletedRequests)
	if err != nil {
		return nil, err
	}

	// 2. Среднее время выполнения заявки (в днях)
	err = pool.QueryRow(ctx, `
		SELECT COALESCE(AVG(completion_date - start_date), 0)
		FROM requests 
		WHERE request_status = 'Выполнена' 
		  AND completion_date IS NOT NULL
	`).Scan(&stats.AverageCompletionTime)
	if err != nil {
		return nil, err
	}

	// 3. Статистика по типам неисправностей (первое слово из описания проблемы)
	rows, err := pool.Query(ctx, `
		SELECT 
			SPLIT_PART(problem_description, ' ', 1) as problem_type,
			COUNT(*) as count,
			ROUND(COUNT(*) * 100.0 / SUM(COUNT(*)) OVER (), 2) as percentage
		FROM requests
		WHERE request_status = 'Выполнена'
		GROUP BY problem_type
		ORDER BY count DESC
		LIMIT 10
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var stat ProblemTypeStat
		err := rows.Scan(&stat.ProblemType, &stat.Count, &stat.Percentage)
		if err != nil {
			return nil, err
		}
		stats.ProblemTypeStats = append(stats.ProblemTypeStats, stat)
	}

	// 4. Статистика по типам техники
	rows2, err := pool.Query(ctx, `
		SELECT 
			climate_tech_type,
			COUNT(*) as count,
			ROUND(COUNT(*) * 100.0 / SUM(COUNT(*)) OVER (), 2) as percentage
		FROM requests
		GROUP BY climate_tech_type
		ORDER BY count DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows2.Close()

	for rows2.Next() {
		var stat TechTypeStat
		err := rows2.Scan(&stat.TechType, &stat.Count, &stat.Percentage)
		if err != nil {
			return nil, err
		}
		stats.TechTypeStats = append(stats.TechTypeStats, stat)
	}

	// 5. Статистика по мастерам
	rows3, err := pool.Query(ctx, `
		SELECT 
			u.user_id,
			u.fio,
			COUNT(CASE WHEN r.request_status = 'Выполнена' THEN 1 END) as completed,
			COUNT(CASE WHEN r.request_status = 'В процессе ремонта' THEN 1 END) as in_progress,
			COALESCE(AVG(CASE 
				WHEN r.request_status = 'Выполнена' AND r.completion_date IS NOT NULL 
				THEN r.completion_date - r.start_date 
			END), 0) as avg_time
		FROM users u
		LEFT JOIN requests r ON u.user_id = r.master_id
		WHERE u.type = 'Мастер'
		GROUP BY u.user_id, u.fio
		ORDER BY completed DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows3.Close()

	for rows3.Next() {
		var stat MasterStat
		err := rows3.Scan(
			&stat.MasterID,
			&stat.MasterName,
			&stat.CompletedRequests,
			&stat.InProgressRequests,
			&stat.AverageTime,
		)
		if err != nil {
			return nil, err
		}
		stats.MasterStats = append(stats.MasterStats, stat)
	}

	return stats, nil
}

// Получить статистику за период
func GetStatisticsByPeriod(ctx context.Context, pool *pgxpool.Pool, startDate, endDate time.Time) (*Statistics, error) {
	stats := &Statistics{}

	// Количество выполненных заявок за период
	err := pool.QueryRow(ctx, `
		SELECT COUNT(*) 
		FROM requests 
		WHERE request_status = 'Выполнена'
		  AND completion_date BETWEEN $1 AND $2
	`, startDate, endDate).Scan(&stats.CompletedRequests)
	if err != nil {
		return nil, err
	}

	// Среднее время выполнения за период
	err = pool.QueryRow(ctx, `
		SELECT COALESCE(AVG(completion_date - start_date), 0)
		FROM requests 
		WHERE request_status = 'Выполнена' 
		  AND completion_date BETWEEN $1 AND $2
		  AND completion_date IS NOT NULL
	`, startDate, endDate).Scan(&stats.AverageCompletionTime)
	if err != nil {
		return nil, err
	}

	// Статистика по неисправностям за период
	rows, err := pool.Query(ctx, `
		SELECT 
			SPLIT_PART(problem_description, ' ', 1) as problem_type,
			COUNT(*) as count,
			ROUND(COUNT(*) * 100.0 / SUM(COUNT(*)) OVER (), 2) as percentage
		FROM requests
		WHERE request_status = 'Выполнена'
		  AND completion_date BETWEEN $1 AND $2
		GROUP BY problem_type
		ORDER BY count DESC
		LIMIT 10
	`, startDate, endDate)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var stat ProblemTypeStat
		err := rows.Scan(&stat.ProblemType, &stat.Count, &stat.Percentage)
		if err != nil {
			return nil, err
		}
		stats.ProblemTypeStats = append(stats.ProblemTypeStats, stat)
	}

	return stats, nil
}

// ============ HANDLERS ============

type Server struct {
	pool *pgxpool.Pool
}

// Middleware для аутентификации
func (s *Server) AuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Получаем токен из заголовка Authorization
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Требуется авторизация"})
			c.Abort()
			return
		}

		// Формат "Bearer <token>"
		if len(authHeader) < 7 || authHeader[:7] != "Bearer " {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Неверный формат токена"})
			c.Abort()
			return
		}
		tokenString := authHeader[7:]

		claims := &Claims{}
		token, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (interface{}, error) {
			return jwtSecret, nil
		})

		if err != nil || !token.Valid {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Невалидный токен"})
			c.Abort()
			return
		}

		// Получаем актуальные данные пользователя из БД по ID из токена
		var user User
		err = s.pool.QueryRow(c.Request.Context(),
			"SELECT user_id, fio, phone, login, type FROM users WHERE user_id = $1",
			claims.UserID,
		).Scan(&user.UserID, &user.FIO, &user.Phone, &user.Login, &user.Type)

		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Пользователь не найден"})
			c.Abort()
			return
		}

		// Проверяем, что роль в токене совпадает с ролью в БД (на случай изменения роли)
		if user.Type != claims.Type {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Роль пользователя изменилась, пожалуйста, войдите снова"})
			c.Abort()
			return
		}

		// Сохраняем пользователя в контекст
		c.Set("user", &user)
		c.Next()
	}
}

// POST /api/login - авторизация
func (s *Server) LoginHandler(c *gin.Context) {
	var input LoginRequest

	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Неверные данные"})
		return
	}

	user, err := AuthenticateUser(c.Request.Context(), s.pool, input.Login, input.Password)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}

	token, err := GenerateToken(*user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Не удалось создать токен"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "Авторизация успешна",
		"user":    user,
		"token":   token,
	})
}

// GET /api/requests - получить все заявки
func (s *Server) GetRequestsHandler(c *gin.Context) {
	user, exists := c.Get("user")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Требуется авторизация"})
		return
	}

	userObj := user.(*User)
	requests, err := GetAllRequests(c.Request.Context(), s.pool, userObj)
	if err != nil {
		log.Printf("Ошибка получения заявок: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Не удалось получить заявки"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"requests": requests,
		"count":    len(requests),
	})
}

// GET /api/requests/:id - получить заявку по ID
func (s *Server) GetRequestByIDHandler(c *gin.Context) {
	user, exists := c.Get("user")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Требуется авторизация"})
		return
	}

	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Неверный ID"})
		return
	}

	userObj := user.(*User)
	request, err := GetRequestByID(c.Request.Context(), s.pool, id, userObj)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Ошибка получения заявки"})
		return
	}

	if request == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Заявка не найдена"})
		return
	}

	c.JSON(http.StatusOK, request)
}

// POST /api/requests - создать заявку
func (s *Server) CreateRequestHandler(c *gin.Context) {
	user, exists := c.Get("user")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Требуется авторизация"})
		return
	}

	userObj := user.(*User)

	// Только клиенты могут создавать заявки
	if userObj.Type != RoleClient {
		c.JSON(http.StatusForbidden, gin.H{"error": "Только клиенты могут создавать заявки"})
		return
	}

	var input CreateRequestInput

	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Неверные данные: " + err.Error()})
		return
	}

	// Устанавливаем client_id из текущего пользователя
	input.ClientID = userObj.UserID

	requestID, err := CreateRequest(c.Request.Context(), s.pool, input)
	if err != nil {
		log.Printf("Ошибка создания заявки: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Не удалось создать заявку"})
		return
	}

	request, _ := GetRequestByID(c.Request.Context(), s.pool, requestID, userObj)
	c.JSON(http.StatusCreated, request)
}

// PUT /api/requests/:id - обновить заявку
func (s *Server) UpdateRequestHandler(c *gin.Context) {
	user, exists := c.Get("user")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Требуется авторизация"})
		return
	}

	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Неверный ID"})
		return
	}

	var input UpdateRequestInput
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Неверные данные"})
		return
	}

	userObj := user.(*User)
	err = UpdateRequest(c.Request.Context(), s.pool, id, input, userObj)
	if err != nil {
		log.Printf("Ошибка обновления заявки: %v", err)
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		return
	}

	request, _ := GetRequestByID(c.Request.Context(), s.pool, id, userObj)
	c.JSON(http.StatusOK, request)
}

// POST /api/requests/:id/assign-master - назначить мастера
func (s *Server) AssignMasterHandler(c *gin.Context) {
	user, exists := c.Get("user")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Требуется авторизация"})
		return
	}

	userObj := user.(*User)

	// Только менеджеры могут назначать мастеров
	if userObj.Type != RoleManager {
		c.JSON(http.StatusForbidden, gin.H{"error": "Только менеджеры могут назначать мастеров"})
		return
	}

	requestID, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Неверный ID заявки"})
		return
	}

	var input AssignMasterInput
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Неверные данные"})
		return
	}

	err = AssignMasterToRequest(c.Request.Context(), s.pool, requestID, input.MasterID)
	if err != nil {
		log.Printf("Ошибка назначения мастера: %v", err)
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	request, _ := GetRequestByID(c.Request.Context(), s.pool, requestID, userObj)
	c.JSON(http.StatusOK, gin.H{
		"message": "Мастер успешно назначен",
		"request": request,
	})
}

// GET /api/masters - получить всех мастеров
func (s *Server) GetMastersHandler(c *gin.Context) {
	masters, err := GetAllMasters(c.Request.Context(), s.pool)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Не удалось получить мастеров"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"masters": masters,
		"count":   len(masters),
	})
}

// GET /api/statistics - получить статистику
func (s *Server) GetStatisticsHandler(c *gin.Context) {
	stats, err := GetStatistics(c.Request.Context(), s.pool)
	if err != nil {
		log.Printf("Ошибка получения статистики: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Не удалось получить статистику"})
		return
	}

	c.JSON(http.StatusOK, stats)
}

// ============ MAIN ============
func main() {
	ctx := context.Background()

	pool, err := pgxpool.New(ctx, "postgres://postgres:zxcqwe123@localhost:5432/postgres")
	if err != nil {
		log.Fatalf("Не удалось создать пул соединений: %v", err)
	}
	defer pool.Close()

	if err := pool.Ping(ctx); err != nil {
		log.Fatalf("Не удалось подключиться к БД: %v", err)
	}

	server := &Server{pool: pool}
	r := gin.Default()

	// Настраиваем CORS, чтобы браузер разрешал наши кастомные заголовки X-User-ID и X-User-Type
	corsConfig := cors.Config{
		AllowOrigins: []string{"*"}, // при необходимости можно сузить до конкретного origin, например "http://localhost"
		AllowMethods: []string{"GET", "POST", "PUT", "OPTIONS"},
		AllowHeaders: []string{"Origin", "Content-Type", "Authorization"},
		ExposeHeaders: []string{
			"Content-Length",
		},
		AllowCredentials: true,
		MaxAge:           12 * time.Hour,
	}
	r.Use(cors.New(corsConfig))

	// API endpoints
	api := r.Group("/api")
	{
		// Публичный endpoint для авторизации
		api.POST("/login", server.LoginHandler)

		// Защищенные endpoints (требуют аутентификации)
		protected := api.Group("")
		protected.Use(server.AuthMiddleware())
		{
			protected.GET("/requests", server.GetRequestsHandler)
			protected.GET("/requests/:id", server.GetRequestByIDHandler)
			protected.POST("/requests", server.CreateRequestHandler)
			protected.PUT("/requests/:id", server.UpdateRequestHandler)
			protected.POST("/requests/:id/assign-master", server.AssignMasterHandler)
			protected.GET("/masters", server.GetMastersHandler)
			protected.GET("/statistics", server.GetStatisticsHandler)
		}
	}

	log.Println("Сервер запущен на :8080")
	if err := r.Run(":8080"); err != nil {
		log.Fatal(err)
	}
}
