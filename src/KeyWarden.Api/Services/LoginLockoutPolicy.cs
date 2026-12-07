using KeyWarden.Api.Models;

namespace KeyWarden.Api.Services;

internal static class LoginLockoutPolicy
{
    // Keep the lockout threshold and duration in one testable policy.
    internal static bool RecordFailure(User user, DateTime now)
    {
        user.FailedLoginCount++;
        if (user.FailedLoginCount < 5)
        {
            return false;
        }

        user.LockoutUntil = now.AddMinutes(15);
        return true;
    }
}
