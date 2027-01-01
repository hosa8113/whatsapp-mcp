package main

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"math"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"bytes"

	"go.mau.fi/whatsmeow"
	waProto "go.mau.fi/whatsmeow/binary/proto"
	"go.mau.fi/whatsmeow/store/sqlstore"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"
)

// Message represents a chat message for our client
type Message struct {
	Time      time.Time
	Sender    string
	Content   string
	IsFromMe  bool
	MediaType string
	Filename  string
}

// messagesSchemaSQL creates the message database. The schema guard compares
// an existing messages.db with exactly these tables (schema_guard.go).
const messagesSchemaSQL = `
		CREATE TABLE IF NOT EXISTS chats (
			jid TEXT PRIMARY KEY,
			name TEXT,
			last_message_time TIMESTAMP
		);
		
		CREATE TABLE IF NOT EXISTS messages (
			id TEXT,
			chat_jid TEXT,
			sender TEXT,
			content TEXT,
			timestamp TIMESTAMP,
			is_from_me BOOLEAN,
			media_type TEXT,
			filename TEXT,
			url TEXT,
			media_key BLOB,
			file_sha256 BLOB,
			file_enc_sha256 BLOB,
			file_length INTEGER,
			PRIMARY KEY (id, chat_jid),
			FOREIGN KEY (chat_jid) REFERENCES chats(jid)
		);

		CREATE TABLE IF NOT EXISTS monitored_jids (
			jid TEXT PRIMARY KEY,
			label TEXT,
			added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		);
	`

// Database handler for storing message history
type MessageStore struct {
	db     *sql.DB
	policy SyncPolicy
}

// Initialize message store in dir (the store directory, prepared by
// prepareRuntimeDirs and prepareDatabaseFiles in production)
func newMessageStoreAt(dir string, policy SyncPolicy) (*MessageStore, error) {
	// Create directory for database if it doesn't exist
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("failed to create store directory: %v", err)
	}

	// Open SQLite database for messages
	db, err := sql.Open("sqlite3", "file:"+filepath.Join(dir, "messages.db")+"?_foreign_keys=on&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("failed to open message database: %v", err)
	}

	// Create tables if they don't exist
	_, err = db.Exec(messagesSchemaSQL)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to create tables: %v", err)
	}

	return &MessageStore{db: db, policy: policy}, nil
}

// Close the database connection
func (store *MessageStore) Close() error {
	return store.db.Close()
}

// MonitoredJID represents an entry in the monitoring allowlist
type MonitoredJID struct {
	JID     string `json:"jid"`
	Label   string `json:"label,omitempty"`
	AddedAt string `json:"added_at,omitempty"`
	// Effective is true if the entry currently permits storage, i.e. it is
	// also part of the static allowlist and dynamic entries are enabled.
	Effective bool `json:"effective"`
}

// normalizeJID converts a bare phone number to a full JID. JIDs
// (anything containing "@", e.g. groups @g.us or channels @newsletter)
// are passed through unchanged.
func normalizeJID(jid string) string {
	jid = strings.TrimSpace(jid)
	if jid != "" && !strings.Contains(jid, "@") {
		return jid + "@s.whatsapp.net"
	}
	return jid
}

// AddMonitoredJID adds a JID to the monitoring allowlist
func (store *MessageStore) AddMonitoredJID(jid, label string) error {
	ctx, cancel := dbContext()
	defer cancel()
	_, err := store.db.ExecContext(ctx,
		"INSERT OR REPLACE INTO monitored_jids (jid, label) VALUES (?, ?)",
		normalizeJID(jid), label,
	)
	return err
}

// RemoveMonitoredJID removes a JID from the monitoring allowlist
func (store *MessageStore) RemoveMonitoredJID(jid string) (bool, error) {
	ctx, cancel := dbContext()
	defer cancel()
	result, err := store.db.ExecContext(ctx, "DELETE FROM monitored_jids WHERE jid = ?", normalizeJID(jid))
	if err != nil {
		return false, err
	}
	rows, _ := result.RowsAffected()
	return rows > 0, nil
}

// ListMonitoredJIDs returns all entries in the monitoring allowlist
func (store *MessageStore) ListMonitoredJIDs() ([]MonitoredJID, error) {
	ctx, cancel := dbContext()
	defer cancel()
	rows, err := store.db.QueryContext(ctx, "SELECT jid, COALESCE(label, ''), COALESCE(added_at, '') FROM monitored_jids ORDER BY added_at")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	jids := []MonitoredJID{}
	for rows.Next() {
		var m MonitoredJID
		if err := rows.Scan(&m.JID, &m.Label, &m.AddedAt); err != nil {
			return nil, err
		}
		m.Effective = store.policy.Mode == SyncModeAllowlist && store.policy.AllowMonitorWrite && store.policy.InStaticAllowlist(m.JID)
		jids = append(jids, m)
	}
	return jids, rows.Err()
}

// ChatAllowed reports whether messages of the given chat JID may be stored
// or read, according to the sync policy. Database errors deny access.
func (store *MessageStore) ChatAllowed(chatJID string) bool {
	return store.policy.Allows(chatJID, store.isMonitored)
}

func (store *MessageStore) isMonitored(chatJID string) (bool, error) {
	ctx, cancel := dbContext()
	defer cancel()
	var matched int
	if err := store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM monitored_jids WHERE jid = ?", chatJID).Scan(&matched); err != nil {
		return false, err
	}
	return matched > 0, nil
}

// Store a chat in the database
func (store *MessageStore) StoreChat(jid, name string, lastMessageTime time.Time) error {
	ctx, cancel := dbContext()
	defer cancel()
	_, err := store.db.ExecContext(ctx,
		"INSERT OR REPLACE INTO chats (jid, name, last_message_time) VALUES (?, ?, ?)",
		jid, name, lastMessageTime,
	)
	return err
}

// Store a message in the database
func (store *MessageStore) StoreMessage(id, chatJID, sender, content string, timestamp time.Time, isFromMe bool,
	mediaType, filename, url string, mediaKey, fileSHA256, fileEncSHA256 []byte, fileLength uint64) error {
	// Only store if there's actual content or media
	if content == "" && mediaType == "" {
		return nil
	}

	ctx, cancel := dbContext()
	defer cancel()
	_, err := store.db.ExecContext(ctx,
		`INSERT OR REPLACE INTO messages 
		(id, chat_jid, sender, content, timestamp, is_from_me, media_type, filename, url, media_key, file_sha256, file_enc_sha256, file_length) 
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, chatJID, sender, content, timestamp, isFromMe, mediaType, filename, url, mediaKey, fileSHA256, fileEncSHA256, fileLength,
	)
	return err
}

// Get messages from a chat
func (store *MessageStore) GetMessages(chatJID string, limit int) ([]Message, error) {
	ctx, cancel := dbContext()
	defer cancel()
	rows, err := store.db.QueryContext(ctx,
		"SELECT sender, content, timestamp, is_from_me, media_type, filename FROM messages WHERE chat_jid = ? ORDER BY timestamp DESC LIMIT ?",
		chatJID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var messages []Message
	for rows.Next() {
		var msg Message
		var timestamp time.Time
		err := rows.Scan(&msg.Sender, &msg.Content, &timestamp, &msg.IsFromMe, &msg.MediaType, &msg.Filename)
		if err != nil {
			return nil, err
		}
		msg.Time = timestamp
		messages = append(messages, msg)
	}

	return messages, nil
}

// Get all chats
func (store *MessageStore) GetChats() (map[string]time.Time, error) {
	ctx, cancel := dbContext()
	defer cancel()
	rows, err := store.db.QueryContext(ctx, "SELECT jid, last_message_time FROM chats ORDER BY last_message_time DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	chats := make(map[string]time.Time)
	for rows.Next() {
		var jid string
		var lastMessageTime time.Time
		err := rows.Scan(&jid, &lastMessageTime)
		if err != nil {
			return nil, err
		}
		chats[jid] = lastMessageTime
	}

	return chats, nil
}

// Extract text content from a message
func extractTextContent(msg *waProto.Message) string {
	if msg == nil {
		return ""
	}

	// Try to get text content
	if text := msg.GetConversation(); text != "" {
		return text
	} else if extendedText := msg.GetExtendedTextMessage(); extendedText != nil {
		return extendedText.GetText()
	}

	// For now, we're ignoring non-text messages
	return ""
}

// SendMessageRequest represents the request body for the send message API
type SendMessageRequest struct {
	Recipient string `json:"recipient"`
	Message   string `json:"message"`
	MediaPath string `json:"media_path,omitempty"`
	// Interactive reply simulation: when set, the message is sent as a real
	// list/button reply carrying the option id, exactly as tapping it would.
	// reply_type: "list" (default when reply_id is set) or "button".
	ReplyID   string `json:"reply_id,omitempty"`
	ReplyType string `json:"reply_type,omitempty"`
	// Stanza id of the ORIGINAL interactive message being replied to. WhatsApp
	// rejects a list/button reply that does not reference a real message (err 479).
	ContextID string `json:"context_id,omitempty"`
}

// sendWhatsAppMessageEx sends a text or media message with optional
// interactive-reply simulation. When replyID is non-empty the message is
// delivered as a genuine list/button reply (ListResponseMessage /
// ButtonsResponseMessage) so the receiving system sees
// metadata.list_reply.id — the same payload a real tap produces — instead of
// plain text.
// recipientJID must come from normalizeRecipient and have passed the
// SendPolicy; this function performs no authorization of its own.
// media must come from MediaDirs.ReadUpload; it is never read from a path here.
// ctx bounds and cancels upload and send. Once SendMessage has been called,
// a timeout or cancellation means the delivery state is unknown.
func sendWhatsAppMessageEx(ctx context.Context, client *whatsmeow.Client, recipientJID types.JID, message string, media *UploadedMedia, replyID string, replyType string, contextID string) (sendOutcome, string) {
	if !client.IsConnected() {
		return sendFailed, "Not connected to WhatsApp"
	}

	var err error
	msg := &waProto.Message{}

	// Check if we have media to send
	if media != nil {
		mediaData := media.Data
		mediaPath := media.Name

		// Determine media type and mime type based on file extension
		fileExt := strings.ToLower(mediaPath[strings.LastIndex(mediaPath, ".")+1:])
		var mediaType whatsmeow.MediaType
		var mimeType string

		// Handle different media types
		switch fileExt {
		// Image types
		case "jpg", "jpeg":
			mediaType = whatsmeow.MediaImage
			mimeType = "image/jpeg"
		case "png":
			mediaType = whatsmeow.MediaImage
			mimeType = "image/png"
		case "gif":
			mediaType = whatsmeow.MediaImage
			mimeType = "image/gif"
		case "webp":
			mediaType = whatsmeow.MediaImage
			mimeType = "image/webp"

		// Audio types
		case "ogg":
			mediaType = whatsmeow.MediaAudio
			mimeType = "audio/ogg; codecs=opus"

		// Video types
		case "mp4":
			mediaType = whatsmeow.MediaVideo
			mimeType = "video/mp4"
		case "avi":
			mediaType = whatsmeow.MediaVideo
			mimeType = "video/avi"
		case "mov":
			mediaType = whatsmeow.MediaVideo
			mimeType = "video/quicktime"

		// Document types (for any other file type)
		default:
			mediaType = whatsmeow.MediaDocument
			mimeType = "application/octet-stream"
		}

		// Upload media to WhatsApp servers
		// Nothing has been sent yet, so an upload error is a definite failure.
		resp, err := client.Upload(ctx, mediaData, mediaType)
		if err != nil {
			appLog.Warn("media_upload_failed", "request_id", requestIDOf(ctx), "error", errorCategory(err))
			return sendFailed, fmt.Sprintf("Error uploading media (%s)", errorCategory(err))
		}
		appLog.Debug("media_uploaded", "request_id", requestIDOf(ctx), "media_type", string(mediaType), "bytes", len(mediaData))

		// Create the appropriate message type based on media type
		switch mediaType {
		case whatsmeow.MediaImage:
			msg.ImageMessage = &waProto.ImageMessage{
				Caption:       proto.String(message),
				Mimetype:      proto.String(mimeType),
				URL:           &resp.URL,
				DirectPath:    &resp.DirectPath,
				MediaKey:      resp.MediaKey,
				FileEncSHA256: resp.FileEncSHA256,
				FileSHA256:    resp.FileSHA256,
				FileLength:    &resp.FileLength,
			}
		case whatsmeow.MediaAudio:
			// Handle ogg audio files
			var seconds uint32 = 30 // Default fallback
			var waveform []byte = nil

			// Try to analyze the ogg file
			if strings.Contains(mimeType, "ogg") {
				analyzedSeconds, analyzedWaveform, err := analyzeOggOpus(mediaData)
				if err == nil {
					seconds = analyzedSeconds
					waveform = analyzedWaveform
				} else {
					return sendFailed, "Failed to analyze Ogg Opus file"
				}
			}

			msg.AudioMessage = &waProto.AudioMessage{
				Mimetype:      proto.String(mimeType),
				URL:           &resp.URL,
				DirectPath:    &resp.DirectPath,
				MediaKey:      resp.MediaKey,
				FileEncSHA256: resp.FileEncSHA256,
				FileSHA256:    resp.FileSHA256,
				FileLength:    &resp.FileLength,
				Seconds:       proto.Uint32(seconds),
				PTT:           proto.Bool(true),
				Waveform:      waveform,
			}
		case whatsmeow.MediaVideo:
			msg.VideoMessage = &waProto.VideoMessage{
				Caption:       proto.String(message),
				Mimetype:      proto.String(mimeType),
				URL:           &resp.URL,
				DirectPath:    &resp.DirectPath,
				MediaKey:      resp.MediaKey,
				FileEncSHA256: resp.FileEncSHA256,
				FileSHA256:    resp.FileSHA256,
				FileLength:    &resp.FileLength,
			}
		case whatsmeow.MediaDocument:
			msg.DocumentMessage = &waProto.DocumentMessage{
				Title:         proto.String(mediaPath[strings.LastIndex(mediaPath, "/")+1:]),
				Caption:       proto.String(message),
				Mimetype:      proto.String(mimeType),
				URL:           &resp.URL,
				DirectPath:    &resp.DirectPath,
				MediaKey:      resp.MediaKey,
				FileEncSHA256: resp.FileEncSHA256,
				FileSHA256:    resp.FileSHA256,
				FileLength:    &resp.FileLength,
			}
		}
	} else if replyID != "" {
		// WhatsApp validates that an interactive reply references the original
		// message; without it the server rejects the stanza (error 479).
		var ctxInfo *waProto.ContextInfo
		if contextID != "" {
			selfJID := client.Store.ID.ToNonAD().String()
			ctxInfo = &waProto.ContextInfo{
				StanzaID:    proto.String(contextID),
				Participant: proto.String(recipientJID.String()),
				RemoteJID:   proto.String(selfJID),
			}
		}
		// Interactive reply: emit the same protobuf a real tap produces, so the
		// receiver gets the option id rather than the rendered label text.
		if replyType == "button" {
			msg.ButtonsResponseMessage = &waProto.ButtonsResponseMessage{
				SelectedButtonID: proto.String(replyID),
				Type:             waProto.ButtonsResponseMessage_DISPLAY_TEXT.Enum(),
				Response: &waProto.ButtonsResponseMessage_SelectedDisplayText{
					SelectedDisplayText: message,
				},
				ContextInfo: ctxInfo,
			}
		} else {
			msg.ListResponseMessage = &waProto.ListResponseMessage{
				Title:    proto.String(message),
				ListType: waProto.ListResponseMessage_SINGLE_SELECT.Enum(),
				SingleSelectReply: &waProto.ListResponseMessage_SingleSelectReply{
					SelectedRowID: proto.String(replyID),
				},
				ContextInfo: ctxInfo,
			}
		}
	} else {
		msg.Conversation = proto.String(message)
	}

	// Send message. Never retried automatically: after a timeout WhatsApp may
	// already have accepted the message.
	_, err = client.SendMessage(ctx, recipientJID, msg)

	if err != nil {
		outcome := classifySendError(ctx, err)
		appLog.Warn("message_send_failed", "request_id", requestIDOf(ctx), "outcome", string(outcome), "error", errorCategory(err))
		if outcome == sendUnknown {
			return outcome, fmt.Sprintf("Delivery status unknown (%s): the message may have been delivered. Do not resend automatically.", errorCategory(err))
		}
		return outcome, fmt.Sprintf("Error sending message (%s)", errorCategory(err))
	}

	return sendSent, "Message sent"
}

// Extract media info from a message
func extractMediaInfo(msg *waProto.Message) (mediaType string, filename string, url string, mediaKey []byte, fileSHA256 []byte, fileEncSHA256 []byte, fileLength uint64) {
	if msg == nil {
		return "", "", "", nil, nil, nil, 0
	}

	// Check for image message
	if img := msg.GetImageMessage(); img != nil {
		return "image", "image_" + time.Now().Format("20060102_150405") + ".jpg",
			img.GetURL(), img.GetMediaKey(), img.GetFileSHA256(), img.GetFileEncSHA256(), img.GetFileLength()
	}

	// Check for video message
	if vid := msg.GetVideoMessage(); vid != nil {
		return "video", "video_" + time.Now().Format("20060102_150405") + ".mp4",
			vid.GetURL(), vid.GetMediaKey(), vid.GetFileSHA256(), vid.GetFileEncSHA256(), vid.GetFileLength()
	}

	// Check for audio message
	if aud := msg.GetAudioMessage(); aud != nil {
		return "audio", "audio_" + time.Now().Format("20060102_150405") + ".ogg",
			aud.GetURL(), aud.GetMediaKey(), aud.GetFileSHA256(), aud.GetFileEncSHA256(), aud.GetFileLength()
	}

	// Check for document message
	if doc := msg.GetDocumentMessage(); doc != nil {
		filename := doc.GetFileName()
		if filename == "" {
			filename = "document_" + time.Now().Format("20060102_150405")
		}
		return "document", filename,
			doc.GetURL(), doc.GetMediaKey(), doc.GetFileSHA256(), doc.GetFileEncSHA256(), doc.GetFileLength()
	}

	return "", "", "", nil, nil, nil, 0
}

// Handle regular incoming messages with media support
func handleMessage(client *whatsmeow.Client, messageStore *MessageStore, msg *events.Message) {
	// Save message to database
	chatJID := msg.Info.Chat.String()
	sender := msg.Info.Sender.User

	// Skip chats not permitted by the sync policy (incl. own outgoing messages)
	if !messageStore.ChatAllowed(chatJID) {
		appLog.Debug("message_skipped", "reason", "sync_policy")
		return
	}

	// Get appropriate chat name (pass nil for conversation since we don't have one for regular messages)
	name := GetChatName(client, messageStore, msg.Info.Chat, chatJID, nil, sender)

	// Update chat in database with the message timestamp (keeps last message time updated)
	err := messageStore.StoreChat(chatJID, name, msg.Info.Timestamp)
	if err != nil {
		appLog.Warn("chat_store_failed", "error", "database_error")
	}

	// Extract text content
	content := extractTextContent(msg.Message)

	// Extract media info
	mediaType, filename, url, mediaKey, fileSHA256, fileEncSHA256, fileLength := extractMediaInfo(msg.Message)

	// Skip if there's no content and no media
	if content == "" && mediaType == "" {
		return
	}

	// Store message in database
	err = messageStore.StoreMessage(
		msg.Info.ID,
		chatJID,
		sender,
		content,
		msg.Info.Timestamp,
		msg.Info.IsFromMe,
		mediaType,
		filename,
		url,
		mediaKey,
		fileSHA256,
		fileEncSHA256,
		fileLength,
	)

	if err != nil {
		appLog.Warn("message_store_failed", "error", "database_error")
		return
	}
	// Metadata only: no content, sender, chat, ID or file name
	appLog.Debug("message_stored", "from_me", msg.Info.IsFromMe, "media_type", mediaType, "content_bytes", len(content))
}

// DownloadMediaRequest represents the request body for the download media API
type DownloadMediaRequest struct {
	MessageID string `json:"message_id"`
	ChatJID   string `json:"chat_jid"`
}

// DownloadMediaResponse represents the response for the download media API
type DownloadMediaResponse struct {
	Success  bool   `json:"success"`
	Message  string `json:"message"`
	Filename string `json:"filename,omitempty"`
	Path     string `json:"path,omitempty"`
}

// Store additional media info in the database
func (store *MessageStore) StoreMediaInfo(id, chatJID, url string, mediaKey, fileSHA256, fileEncSHA256 []byte, fileLength uint64) error {
	ctx, cancel := dbContext()
	defer cancel()
	_, err := store.db.ExecContext(ctx,
		"UPDATE messages SET url = ?, media_key = ?, file_sha256 = ?, file_enc_sha256 = ?, file_length = ? WHERE id = ? AND chat_jid = ?",
		url, mediaKey, fileSHA256, fileEncSHA256, fileLength, id, chatJID,
	)
	return err
}

// Get media info from the database
func (store *MessageStore) GetMediaInfo(id, chatJID string) (string, string, string, []byte, []byte, []byte, uint64, error) {
	ctx, cancel := dbContext()
	defer cancel()
	var mediaType, filename, url string
	var mediaKey, fileSHA256, fileEncSHA256 []byte
	var fileLength uint64

	err := store.db.QueryRowContext(ctx,
		"SELECT media_type, filename, url, media_key, file_sha256, file_enc_sha256, file_length FROM messages WHERE id = ? AND chat_jid = ?",
		id, chatJID,
	).Scan(&mediaType, &filename, &url, &mediaKey, &fileSHA256, &fileEncSHA256, &fileLength)

	return mediaType, filename, url, mediaKey, fileSHA256, fileEncSHA256, fileLength, err
}

// MediaDownloader implements the whatsmeow.DownloadableMessage interface
type MediaDownloader struct {
	URL           string
	DirectPath    string
	MediaKey      []byte
	FileLength    uint64
	FileSHA256    []byte
	FileEncSHA256 []byte
	MediaType     whatsmeow.MediaType
}

// GetDirectPath implements the DownloadableMessage interface
func (d *MediaDownloader) GetDirectPath() string {
	return d.DirectPath
}

// GetURL implements the DownloadableMessage interface
func (d *MediaDownloader) GetURL() string {
	return d.URL
}

// GetMediaKey implements the DownloadableMessage interface
func (d *MediaDownloader) GetMediaKey() []byte {
	return d.MediaKey
}

// GetFileLength implements the DownloadableMessage interface
func (d *MediaDownloader) GetFileLength() uint64 {
	return d.FileLength
}

// GetFileSHA256 implements the DownloadableMessage interface
func (d *MediaDownloader) GetFileSHA256() []byte {
	return d.FileSHA256
}

// GetFileEncSHA256 implements the DownloadableMessage interface
func (d *MediaDownloader) GetFileEncSHA256() []byte {
	return d.FileEncSHA256
}

// GetMediaType implements the DownloadableMessage interface
func (d *MediaDownloader) GetMediaType() whatsmeow.MediaType {
	return d.MediaType
}

// Function to download media from a message. The file is written to the
// media download directory under an internally generated name (never the
// chat JID or the sender's file name), with 0600 and without overwriting.
func downloadMedia(ctx context.Context, client *whatsmeow.Client, messageStore *MessageStore, media *MediaDirs, messageID, chatJID string) (bool, string, string, string, error) {
	// Query the database for the message
	var mediaType, filename, url string
	var mediaKey, fileSHA256, fileEncSHA256 []byte
	var fileLength uint64
	var err error

	// Get media info from the database
	mediaType, filename, url, mediaKey, fileSHA256, fileEncSHA256, fileLength, err = messageStore.GetMediaInfo(messageID, chatJID)

	if err != nil {
		// Try to get basic info if extended info isn't available
		err = messageStore.db.QueryRowContext(ctx,
			"SELECT media_type, filename FROM messages WHERE id = ? AND chat_jid = ?",
			messageID, chatJID,
		).Scan(&mediaType, &filename)

		if err != nil {
			return false, "", "", "", fmt.Errorf("failed to find message")
		}
	}

	// Check if this is a media message
	var waMediaType whatsmeow.MediaType
	switch mediaType {
	case "":
		return false, "", "", "", fmt.Errorf("not a media message")
	case "image":
		waMediaType = whatsmeow.MediaImage
	case "video":
		waMediaType = whatsmeow.MediaVideo
	case "audio":
		waMediaType = whatsmeow.MediaAudio
	case "document":
		waMediaType = whatsmeow.MediaDocument
	default:
		return false, "", "", "", fmt.Errorf("unsupported media type")
	}

	name := downloadFileName(mediaType, chatJID, messageID, filename)

	// Same message downloaded before: return the existing file
	if path, exists, err := media.existingDownload(name); err != nil {
		return false, "", "", "", err
	} else if exists {
		return true, mediaType, filename, path, nil
	}

	// If we don't have all the media info we need, we can't download
	if url == "" || len(mediaKey) == 0 || len(fileSHA256) == 0 || len(fileEncSHA256) == 0 || fileLength == 0 {
		return false, "", "", "", fmt.Errorf("incomplete media information for download")
	}
	if fileLength > uint64(media.MaxDownloadBytes) {
		return false, "", "", "", fmt.Errorf("failed to download media: %w", errMediaTooLarge)
	}

	downloader := &MediaDownloader{
		URL:           url,
		DirectPath:    extractDirectPathFromURL(url),
		MediaKey:      mediaKey,
		FileLength:    fileLength,
		FileSHA256:    fileSHA256,
		FileEncSHA256: fileEncSHA256,
		MediaType:     waMediaType,
	}

	// Stream to disk; the limited file aborts the download once it exceeds the limit
	path, err := media.writeDownload(name, func(f *limitedFile) error {
		return client.DownloadToFile(ctx, downloader, f)
	})
	if err != nil {
		// Library errors can contain URLs or JIDs; only the category is exposed.
		switch {
		case errors.Is(err, errMediaTooLarge):
			return false, "", "", "", fmt.Errorf("failed to download media: %w", errMediaTooLarge)
		case ctx.Err() != nil:
			return false, "", "", "", fmt.Errorf("failed to download media (%s): %w", errorCategory(ctx.Err()), ctx.Err())
		default:
			return false, "", "", "", fmt.Errorf("failed to download media (%s)", errorCategory(err))
		}
	}

	return true, mediaType, filename, path, nil
}

// Extract direct path from a WhatsApp media URL
func extractDirectPathFromURL(url string) string {
	// The direct path is typically in the URL, we need to extract it
	// Example URL: https://mmg.whatsapp.net/v/t62.7118-24/13812002_698058036224062_3424455886509161511_n.enc?ccb=11-4&oh=...

	// Find the path part after the domain
	parts := strings.SplitN(url, ".net/", 2)
	if len(parts) < 2 {
		return url // Return original URL if parsing fails
	}

	pathPart := parts[1]

	// Remove query parameters
	pathPart = strings.SplitN(pathPart, "?", 2)[0]

	// Create proper direct path format
	return "/" + pathPart
}

// Start a REST API server to expose the WhatsApp client functionality.
// The listener is opened synchronously so bind errors are reported to the
// caller. Request contexts derive from opsCtx, so cancelling it aborts all
// running operations during shutdown.
func startRESTServer(opsCtx context.Context, cfg Config, client *whatsmeow.Client, messageStore *MessageStore, media *MediaDirs, health *lifecycle) (*http.Server, error) {
	mux := http.NewServeMux()
	registerRESTRoutes(mux, client, messageStore, media, cfg.Send, health)
	server := newRESTServer(cfg, mux)
	server.BaseContext = func(net.Listener) context.Context { return opsCtx }

	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return nil, fmt.Errorf("failed to listen on the configured port: %w", err)
	}
	appLog.Info("rest_listening", "loopback", cfg.IsLoopback(), "port", cfg.Port, "auth", "bearer")

	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			appLog.Error("rest_server_stopped", "error", "serve_failed")
		}
	}()
	return server, nil
}

// registerRESTRoutes registers the bridge API handlers on mux. Authentication
// is applied to the whole mux by newRESTServer, not per route.
func registerRESTRoutes(mux *http.ServeMux, client *whatsmeow.Client, messageStore *MessageStore, media *MediaDirs, send SendPolicy, health *lifecycle) {
	// Sending: the send policy is applied before any media or WhatsApp access
	mux.HandleFunc("/api/send", sendHandler(newSendDeps(send, client, media)))
	mux.HandleFunc("/api/send/check", sendCheckHandler(send))

	// Handler for downloading media
	mux.HandleFunc("/api/download", func(w http.ResponseWriter, r *http.Request) {
		// Only allow POST requests
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		// Parse the request body
		var req DownloadMediaRequest
		if !decodeJSONBody(w, r, &req) {
			return
		}

		// Validate request
		if req.MessageID == "" || req.ChatJID == "" {
			http.Error(w, "Message ID and Chat JID are required", http.StatusBadRequest)
			return
		}

		// Stored messages outside the current sync policy stay inaccessible
		if !messageStore.ChatAllowed(req.ChatJID) {
			writeJSON(w, http.StatusForbidden, map[string]interface{}{"success": false, "message": "Chat not permitted by sync policy"})
			return
		}

		if !media.tryAcquire() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{"success": false, "message": "Too many concurrent media operations, try again later"})
			return
		}
		defer media.release()
		ctx, cancel := context.WithTimeout(r.Context(), mediaOperationTimeout)
		defer cancel()

		// Download the media
		success, mediaType, filename, path, err := downloadMedia(ctx, client, messageStore, media, req.MessageID, req.ChatJID)
		appLog.Info("media_download_result", "request_id", requestIDOf(r.Context()), "success", success && err == nil, "error", errorCategory(err))

		// Set response headers
		w.Header().Set("Content-Type", "application/json")

		// Handle download result
		if !success || err != nil {
			errMsg := "Unknown error"
			if err != nil {
				errMsg = err.Error()
			}

			w.WriteHeader(mediaErrorStatus(err))
			json.NewEncoder(w).Encode(DownloadMediaResponse{
				Success: false,
				Message: fmt.Sprintf("Failed to download media: %s", errMsg),
			})
			return
		}

		// Send successful response
		json.NewEncoder(w).Encode(DownloadMediaResponse{
			Success:  true,
			Message:  fmt.Sprintf("Successfully downloaded %s media", mediaType),
			Filename: filename,
			Path:     path,
		})
	})

	// Handler for the monitoring allowlist (see monitor.go)
	mux.HandleFunc("/api/monitor", monitorHandler(messageStore))
	mux.HandleFunc("/api/policy", policyHandler(messageStore, send))
	// Lifecycle state only: no database, no WhatsApp call (see readiness.go)
	mux.HandleFunc("/api/health", healthHandler(health))
}

func main() {
	os.Exit(run(os.Args[1:]))
}

// run dispatches the optional subcommand and returns the process exit code.
func run(args []string) int {
	if len(args) > 0 {
		if args[0] == "healthcheck" {
			return runHealthcheck(args[1:], os.Getenv, os.Stderr)
		}
		fmt.Fprintln(os.Stderr, "Usage: whatsapp-client [healthcheck]")
		return 2
	}
	return runBridge()
}

// runBridge returns the process exit code, so deferred cleanup always runs.
func runBridge() int {
	// Validate configuration before any session data is opened or a
	// connection to WhatsApp is attempted.
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Configuration error: %v\n", err)
		return 2
	}

	// Logs go to stderr only; stdout is reserved for the interactive QR code.
	appLog = newLogger(cfg.Log, os.Stderr)
	log.SetFlags(0)
	log.SetOutput(eventWriter{event: "stdlib_log", level: slog.LevelWarn})
	appLog.Info("bridge_starting", "log_level", cfg.Log.Level.String(), "log_json", cfg.Log.JSON, "timezone", cfg.Log.Location.String())
	if !cfg.IsLoopback() {
		appLog.Warn("rest_non_loopback_bind")
	}
	logSyncPolicy(cfg.Policy)
	logSendPolicy(cfg.Send)

	// Lower RLIMIT_NOFILE before any file, socket or database is opened.
	if soft, hard, err := applyOpenFilesLimit(cfg.MaxOpenFiles); err != nil {
		appLog.Error("open_files_limit_failed", "reason", err.Error())
		return 1
	} else if openFilesLimitEnforced {
		appLog.Info("open_files_limit", "soft", soft, "hard", hard)
	} else {
		appLog.Warn("open_files_limit_not_enforced")
	}

	// SIGINT/SIGTERM start the graceful shutdown (also during pairing).
	signalCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	// Private files only (also SQLite WAL/SHM/journal created later), then
	// create and verify the runtime directories.
	setPrivateUmask()
	prepared, warnings, err := prepareRuntimeDirs(cfg.Dirs)
	for _, w := range warnings {
		appLog.Warn("runtime_permissions_tightened", "detail", w)
	}
	if err != nil {
		appLog.Error("runtime_dir_check_failed", "detail", err.Error())
		return 1
	}
	defer prepared.Close()
	if !unixPermissionsEnforced {
		appLog.Warn("unix_permissions_not_enforced")
	}

	// Exclusive session lock before any session or message file is created,
	// changed or opened and before REST or WhatsApp start; held until the
	// process exits.
	if err := lockSession(prepared.Store); err != nil {
		if errors.Is(err, errSessionLocked) {
			appLog.Error("session_locked")
		} else {
			appLog.Error("session_lock_failed", "reason", sessionLockReason(err))
		}
		return 1
	}
	appLog.Info("session_lock_acquired")

	// S5: read-only schema check before any database file is created,
	// changed or opened for writing (whatsmeow would migrate automatically).
	schemaCtx, cancelSchema := context.WithTimeout(signalCtx, schemaCheckTimeout)
	schema, err := checkDatabaseSchemas(schemaCtx, prepared)
	cancelSchema()
	var refusal *schemaRefusal
	if errors.As(err, &refusal) {
		appLog.Error("session_schema_refused", "session", refusal.session, "messages", refusal.messages, "registered", schema.Registered, "reason", refusal.reason)
		return 1
	} else if err != nil {
		appLog.Error("session_schema_check_failed", "detail", err.Error())
		return 1
	}
	appLog.Info("session_schema_checked", "session", schema.Session, "messages", schema.Messages, "registered", schema.Registered, "fresh", schema.Fresh)

	// S1: every start that may change the session raises its generation first.
	generation, err := advanceSessionGeneration(prepared.Store)
	if err != nil {
		appLog.Error("session_generation_failed", "detail", err.Error())
		return 1
	}
	appLog.Info("session_generation_advanced", "generation", generation)

	warnings, err = prepared.prepareDatabaseFiles()
	for _, w := range warnings {
		appLog.Warn("runtime_permissions_tightened", "detail", w)
	}
	if err != nil {
		appLog.Error("runtime_dir_check_failed", "detail", err.Error())
		return 1
	}
	if err := recheckDatabaseFiles(prepared, schema); err != nil {
		appLog.Error("session_schema_check_failed", "detail", err.Error())
		return 1
	}
	media := newMediaDirs(cfg.Dirs, prepared, cfg.Limits)
	if n := media.cleanupPartials(); n > 0 {
		appLog.Info("stale_partial_downloads_removed", "count", n)
	}

	// Session store; whatsmeow logs only templates through the adapter
	container, err := sqlstore.New(context.Background(), "sqlite3", "file:"+filepath.Join(cfg.Dirs.Store, sessionDBName)+"?_foreign_keys=on&_busy_timeout=5000", newWALogger("Database"))
	if err != nil {
		appLog.Error("session_store_open_failed", "error", "database_error")
		return 1
	}
	defer container.Close()

	// Get device store - This contains session information
	deviceStore, err := container.GetFirstDevice(context.Background())
	if err != nil {
		if err == sql.ErrNoRows {
			// No device exists, create one
			deviceStore = container.NewDevice()
			appLog.Info("device_created")
		} else {
			appLog.Error("device_load_failed", "error", "database_error")
			return 1
		}
	}

	// Create client instance
	client := whatsmeow.NewClient(deviceStore, newWALogger("Client"))
	if client == nil {
		appLog.Error("client_create_failed")
		return 1
	}

	// Initialize message store (store directory in the legacy layout)
	messageStore, err := newMessageStoreAt(cfg.Dirs.Messages, cfg.Policy)
	if err != nil {
		appLog.Error("message_store_open_failed", "error", "database_error")
		return 1
	}
	defer messageStore.Close()
	layout := "shared"
	if cfg.Dirs.SeparateMessages() {
		layout = "separate"
	}
	appLog.Info("runtime_layout", "messages_dir", layout)

	// Readiness requires REST plus a login confirmed by WhatsApp; the local
	// client flags are re-checked on every health request.
	lc := newLifecycle(func() (bool, bool) { return client.IsConnected(), client.IsLoggedIn() })

	// Setup event handling for messages, history sync and the lifecycle
	client.AddEventHandler(func(evt interface{}) {
		switch v := evt.(type) {
		case *events.Message:
			// Process regular messages
			handleMessage(client, messageStore, v)

		case *events.HistorySync:
			// Process history sync events
			handleHistorySync(client, messageStore, v)

		case *events.Connected:
			appLog.Info("whatsapp_connected")
			lc.Connected(client.IsConnected())

		case *events.Disconnected:
			appLog.Warn("whatsapp_disconnected")
			lc.Disconnected()

		case *events.LoggedOut:
			appLog.Warn("whatsapp_logged_out", "reason", v.Reason.String())
			lc.LoggedOut()

		case *events.StreamReplaced:
			appLog.Warn("whatsapp_connection_lost", "reason", "stream_replaced")
			lc.Disconnected()

		case *events.TemporaryBan:
			appLog.Warn("whatsapp_connection_lost", "reason", "temporary_ban")
			lc.Disconnected()

		case *events.ClientOutdated:
			appLog.Warn("whatsapp_connection_lost", "reason", "client_outdated")
			lc.Disconnected()

		case *events.ConnectFailure:
			appLog.Warn("whatsapp_connection_lost", "reason", "connect_failure")
			lc.Disconnected()

		case *events.CATRefreshError:
			appLog.Warn("whatsapp_connection_lost", "reason", "cat_refresh_failed")
			lc.Disconnected()

		case *events.KeepAliveTimeout:
			lc.KeepAliveTimeout()

		case *events.KeepAliveRestored:
			appLog.Info("whatsapp_keepalive_restored")
			lc.KeepAliveRestored()
		}
	})

	// A paired device starts headless; only pairing needs a terminal. Without
	// one, no listener is opened and no connection to WhatsApp is attempted.
	paired := client.Store.ID != nil
	terminal := isInteractiveTerminal(os.Stdout)
	appLog.Info("whatsapp_session_start", "paired", paired)
	if !paired && !terminal {
		appLog.Error("pairing_requires_terminal")
		return 1
	}

	// The REST API (and GET /api/health) is available while WhatsApp
	// connects; a port conflict stops the bridge before WhatsApp is contacted.
	opsCtx, cancelOps := context.WithCancel(context.Background())
	defer cancelOps()
	server, err := startRESTServer(opsCtx, cfg, client, messageStore, media, lc)
	if err != nil {
		appLog.Error("rest_listen_failed")
		return 1
	}
	lc.RESTListening()
	abort := func() int {
		lc.Stopping()
		gracefulShutdown(server, cancelOps, client, shutdownTimeout)
		return 1
	}

	// Connect to WhatsApp. The connection context of whatsmeow also controls
	// the connection lifetime, so only the wait is bounded, not Connect itself.
	if !paired {
		lc.Pairing()
	}
	if err := startSession(signalCtx, client, paired, terminal, os.Stdout); err != nil {
		if errors.Is(err, errPairingTerminal) {
			appLog.Error("pairing_requires_terminal")
		} else {
			appLog.Error("whatsapp_start_failed", "paired", paired, "error", errorCategory(err))
		}
		return abort()
	}
	lc.PairingFinished()

	// bridge_ready is logged by the lifecycle once the login is confirmed.
	if err := lc.WaitConnected(signalCtx, connectTimeout); err != nil {
		appLog.Error("whatsapp_connect_failed", "error", errorCategory(err))
		return abort()
	}

	// Wait for termination signal
	<-signalCtx.Done()
	lc.Stopping()
	appLog.Info("shutdown_started")
	result := gracefulShutdown(server, cancelOps, client, shutdownTimeout)
	removed := media.cleanupPartials()
	appLog.Info("shutdown_complete", "forced", result.Forced, "duration_ms", result.Duration.Milliseconds(), "partials_removed", removed)
	return 0
}

// GetChatName determines the appropriate name for a chat based on JID and other info
func GetChatName(client *whatsmeow.Client, messageStore *MessageStore, jid types.JID, chatJID string, conversation interface{}, sender string) string {
	// First, check if chat already exists in database with a name
	var existingName string
	dbCtx, dbCancel := dbContext()
	err := messageStore.db.QueryRowContext(dbCtx, "SELECT name FROM chats WHERE jid = ?", chatJID).Scan(&existingName)
	dbCancel()
	if err == nil && existingName != "" {
		// Chat exists with a name, use that
		appLog.Debug("chat_name_resolved", "source", "stored")
		return existingName
	}

	// Need to determine chat name
	var name string

	if jid.Server == "g.us" {
		// This is a group chat

		// Use conversation data if provided (from history sync)
		if conversation != nil {
			// Extract name from conversation if available
			// This uses type assertions to handle different possible types
			var displayName, convName *string
			// Try to extract the fields we care about regardless of the exact type
			v := reflect.ValueOf(conversation)
			if v.Kind() == reflect.Ptr && !v.IsNil() {
				v = v.Elem()

				// Try to find DisplayName field
				if displayNameField := v.FieldByName("DisplayName"); displayNameField.IsValid() && displayNameField.Kind() == reflect.Ptr && !displayNameField.IsNil() {
					dn := displayNameField.Elem().String()
					displayName = &dn
				}

				// Try to find Name field
				if nameField := v.FieldByName("Name"); nameField.IsValid() && nameField.Kind() == reflect.Ptr && !nameField.IsNil() {
					n := nameField.Elem().String()
					convName = &n
				}
			}

			// Use the name we found
			if displayName != nil && *displayName != "" {
				name = *displayName
			} else if convName != nil && *convName != "" {
				name = *convName
			}
		}

		// If we didn't get a name, try group info
		if name == "" {
			ctx, cancel := context.WithTimeout(context.Background(), groupInfoTimeout)
			groupInfo, err := client.GetGroupInfo(ctx, jid)
			cancel()
			if err == nil && groupInfo.Name != "" {
				name = groupInfo.Name
			} else {
				// Fallback name for groups
				name = fmt.Sprintf("Group %s", jid.User)
			}
		}

		appLog.Debug("chat_name_resolved", "source", "group")
	} else {
		// This is an individual contact

		// Just use contact info (full name)
		ctx, cancel := context.WithTimeout(context.Background(), contactLookupTimeout)
		contact, err := client.Store.Contacts.GetContact(ctx, jid)
		cancel()
		if err == nil && contact.FullName != "" {
			name = contact.FullName
		} else if sender != "" {
			// Fallback to sender
			name = sender
		} else {
			// Last fallback to JID
			name = jid.User
		}

		appLog.Debug("chat_name_resolved", "source", "contact")
	}

	return name
}

// Handle history sync events
func handleHistorySync(client *whatsmeow.Client, messageStore *MessageStore, historySync *events.HistorySync) {
	appLog.Info("history_sync_received", "conversations", len(historySync.Data.Conversations))

	if messageStore.policy.Mode == SyncModeNone {
		appLog.Info("history_sync_not_stored", "reason", "sync_mode_none")
		return
	}

	syncedCount := 0
	skippedCount := 0
	failedCount := 0
	for _, conversation := range historySync.Data.Conversations {
		// Parse JID from the conversation
		if conversation.ID == nil {
			continue
		}

		chatJID := *conversation.ID

		// Try to parse the JID
		jid, err := types.ParseJID(chatJID)
		if err != nil {
			appLog.Warn("history_sync_invalid_jid")
			continue
		}

		// Skip chats not permitted by the sync policy
		if !messageStore.ChatAllowed(chatJID) {
			skippedCount++
			continue
		}

		// Get appropriate chat name by passing the history sync conversation directly
		name := GetChatName(client, messageStore, jid, chatJID, conversation, "")

		// Process messages
		messages := conversation.Messages
		if len(messages) > 0 {
			// Update chat with latest message timestamp
			latestMsg := messages[0]
			if latestMsg == nil || latestMsg.Message == nil {
				continue
			}

			// Get timestamp from message info
			timestamp := time.Time{}
			if ts := latestMsg.Message.GetMessageTimestamp(); ts != 0 {
				timestamp = time.Unix(int64(ts), 0)
			} else {
				continue
			}

			messageStore.StoreChat(chatJID, name, timestamp)

			// Store messages
			for _, msg := range messages {
				if msg == nil || msg.Message == nil {
					continue
				}

				// Extract text content
				var content string
				if msg.Message.Message != nil {
					if conv := msg.Message.Message.GetConversation(); conv != "" {
						content = conv
					} else if ext := msg.Message.Message.GetExtendedTextMessage(); ext != nil {
						content = ext.GetText()
					}
				}

				// Extract media info
				var mediaType, filename, url string
				var mediaKey, fileSHA256, fileEncSHA256 []byte
				var fileLength uint64

				if msg.Message.Message != nil {
					mediaType, filename, url, mediaKey, fileSHA256, fileEncSHA256, fileLength = extractMediaInfo(msg.Message.Message)
				}

				// Skip messages with no content and no media
				if content == "" && mediaType == "" {
					continue
				}

				// Determine sender
				var sender string
				isFromMe := false
				if msg.Message.Key != nil {
					if msg.Message.Key.FromMe != nil {
						isFromMe = *msg.Message.Key.FromMe
					}
					if !isFromMe && msg.Message.Key.Participant != nil && *msg.Message.Key.Participant != "" {
						sender = *msg.Message.Key.Participant
					} else if isFromMe {
						sender = client.Store.ID.User
					} else {
						sender = jid.User
					}
				} else {
					sender = jid.User
				}

				// Store message
				msgID := ""
				if msg.Message.Key != nil && msg.Message.Key.ID != nil {
					msgID = *msg.Message.Key.ID
				}

				// Get message timestamp
				timestamp := time.Time{}
				if ts := msg.Message.GetMessageTimestamp(); ts != 0 {
					timestamp = time.Unix(int64(ts), 0)
				} else {
					continue
				}

				err = messageStore.StoreMessage(
					msgID,
					chatJID,
					sender,
					content,
					timestamp,
					isFromMe,
					mediaType,
					filename,
					url,
					mediaKey,
					fileSHA256,
					fileEncSHA256,
					fileLength,
				)
				if err != nil {
					failedCount++
				} else {
					syncedCount++
				}
			}
		}
	}

	appLog.Info("history_sync_complete", "stored_messages", syncedCount, "failed_messages", failedCount, "skipped_conversations", skippedCount)
}

// analyzeOggOpus tries to extract duration and generate a simple waveform from an Ogg Opus file
func analyzeOggOpus(data []byte) (duration uint32, waveform []byte, err error) {
	// Try to detect if this is a valid Ogg file by checking for the "OggS" signature
	// at the beginning of the file
	if len(data) < 4 || string(data[0:4]) != "OggS" {
		return 0, nil, fmt.Errorf("not a valid Ogg file (missing OggS signature)")
	}

	// Parse Ogg pages to find the last page with a valid granule position
	var lastGranule uint64
	var sampleRate uint32 = 48000 // Default Opus sample rate
	var preSkip uint16 = 0
	var foundOpusHead bool

	// Scan through the file looking for Ogg pages
	for i := 0; i < len(data); {
		// Check if we have enough data to read Ogg page header
		if i+27 >= len(data) {
			break
		}

		// Verify Ogg page signature
		if string(data[i:i+4]) != "OggS" {
			// Skip until next potential page
			i++
			continue
		}

		// Extract header fields
		granulePos := binary.LittleEndian.Uint64(data[i+6 : i+14])
		pageSeqNum := binary.LittleEndian.Uint32(data[i+18 : i+22])
		numSegments := int(data[i+26])

		// Extract segment table
		if i+27+numSegments >= len(data) {
			break
		}
		segmentTable := data[i+27 : i+27+numSegments]

		// Calculate page size
		pageSize := 27 + numSegments
		for _, segLen := range segmentTable {
			pageSize += int(segLen)
		}

		// Check if we're looking at an OpusHead packet (should be in first few pages)
		if !foundOpusHead && pageSeqNum <= 1 {
			// Look for "OpusHead" marker in this page
			pageData := data[i : i+pageSize]
			headPos := bytes.Index(pageData, []byte("OpusHead"))
			if headPos >= 0 && headPos+12 < len(pageData) {
				// Found OpusHead, extract sample rate and pre-skip
				// OpusHead format: Magic(8) + Version(1) + Channels(1) + PreSkip(2) + SampleRate(4) + ...
				headPos += 8 // Skip "OpusHead" marker
				// PreSkip is 2 bytes at offset 10
				if headPos+12 <= len(pageData) {
					preSkip = binary.LittleEndian.Uint16(pageData[headPos+10 : headPos+12])
					sampleRate = binary.LittleEndian.Uint32(pageData[headPos+12 : headPos+16])
					foundOpusHead = true
				}
			}
		}

		// Keep track of last valid granule position
		if granulePos != 0 {
			lastGranule = granulePos
		}

		// Move to next page
		i += pageSize
	}

	if !foundOpusHead {
		appLog.Debug("ogg_opus_head_missing")
	}

	// Calculate duration based on granule position
	if lastGranule > 0 {
		// Formula for duration: (lastGranule - preSkip) / sampleRate
		durationSeconds := float64(lastGranule-uint64(preSkip)) / float64(sampleRate)
		duration = uint32(math.Ceil(durationSeconds))
	} else {
		// Fallback to rough estimation if granule position not found
		appLog.Debug("ogg_granule_missing")
		durationEstimate := float64(len(data)) / 2000.0 // Very rough approximation
		duration = uint32(durationEstimate)
	}

	// Make sure we have a reasonable duration (at least 1 second, at most 300 seconds)
	if duration < 1 {
		duration = 1
	} else if duration > 300 {
		duration = 300
	}

	// Generate waveform
	waveform = placeholderWaveform(duration)

	appLog.Debug("ogg_opus_analyzed", "bytes", len(data), "duration_s", duration)

	return duration, waveform, nil
}

// min returns the smaller of x or y
func min(x, y int) int {
	if x < y {
		return x
	}
	return y
}

// placeholderWaveform generates a synthetic waveform for WhatsApp voice messages
// that appears natural with some variability based on the duration
func placeholderWaveform(duration uint32) []byte {
	// WhatsApp expects a 64-byte waveform for voice messages
	const waveformLength = 64
	waveform := make([]byte, waveformLength)

	// Seed the random number generator for consistent results with the same duration
	rand.Seed(int64(duration))

	// Create a more natural looking waveform with some patterns and variability
	// rather than completely random values

	// Base amplitude and frequency - longer messages get faster frequency
	baseAmplitude := 35.0
	frequencyFactor := float64(min(int(duration), 120)) / 30.0

	for i := range waveform {
		// Position in the waveform (normalized 0-1)
		pos := float64(i) / float64(waveformLength)

		// Create a wave pattern with some randomness
		// Use multiple sine waves of different frequencies for more natural look
		val := baseAmplitude * math.Sin(pos*math.Pi*frequencyFactor*8)
		val += (baseAmplitude / 2) * math.Sin(pos*math.Pi*frequencyFactor*16)

		// Add some randomness to make it look more natural
		val += (rand.Float64() - 0.5) * 15

		// Add some fade-in and fade-out effects
		fadeInOut := math.Sin(pos * math.Pi)
		val = val * (0.7 + 0.3*fadeInOut)

		// Center around 50 (typical voice baseline)
		val = val + 50

		// Ensure values stay within WhatsApp's expected range (0-100)
		if val < 0 {
			val = 0
		} else if val > 100 {
			val = 100
		}

		waveform[i] = byte(val)
	}

	return waveform
}
