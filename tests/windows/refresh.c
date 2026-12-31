// libs: userenv
// says: user 1, computer 1
// says: section 1 0
#include <windows.h>
#include <stdio.h>
#include <userenv.h>

int main(void) {
    BOOL user = RefreshPolicyEx(FALSE, 0), pc = RefreshPolicyEx(TRUE, 0);
    printf("user %d, computer %d\n", user, pc);
    HANDLE h = EnterCriticalPolicySection(TRUE);
    printf("section %d %lu\n", h != NULL, h && LeaveCriticalPolicySection(h) ? 0 : GetLastError());
    return 0;
}
