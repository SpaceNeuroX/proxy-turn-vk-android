package main

import (
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
)

// VK отключил анонимный вход в звонки (02.12.2026): VK Calls отвечает
// error_code=960, legacy-путь — error_code=9005, оба с текстом
// "Call requires auth: anonymous calls are disabled". Это не «мёртвый
// звонок»: ссылка живая, в неё пускают только с аккаунтом VK.
var vkAnonDisabledCodeRe = regexp.MustCompile(`error_code[=:]\s*(960|9005)\b`)

func isVkAnonDisabledError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "anonymous calls are disabled") ||
		vkAnonDisabledCodeRe.MatchString(text)
}

var vkAnonDisabledOnce sync.Once

// announceVkAnonDisabled один раз сообщает приложению, что без аккаунта
// подключиться нельзя: строка VK_ANON_DISABLED| ловится в TunnelManager.
func announceVkAnonDisabled() {
	vkAnonDisabledOnce.Do(func() {
		log.Printf("[VK Auth] VK отключил анонимный вход в звонки — нужен вход через аккаунт VK")
		fmt.Println("VK_ANON_DISABLED|")
	})
}
