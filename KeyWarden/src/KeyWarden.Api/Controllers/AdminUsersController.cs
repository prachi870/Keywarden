using KeyWarden.Api.Data;
using KeyWarden.Api.Dtos;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace KeyWarden.Api.Controllers;

[ApiController]
[Route("api/admin/users")]
[Authorize(Roles = "Admin")]
public sealed class AdminUsersController(KeyWardenDbContext database) : ControllerBase
{
    [HttpPost("{id:int}/role")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> ChangeRole(int id, ChangeRoleRequest request)
    {
        var user = await database.Users.SingleOrDefaultAsync(candidate => candidate.Id == id);
        if (user is null)
        {
            return NotFound(new { message = "User was not found." });
        }

        user.Role = request.Role;
        await database.SaveChangesAsync();
        return NoContent();
    }
}
