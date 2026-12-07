using KeyWarden.Api.Models;
using Microsoft.EntityFrameworkCore;

namespace KeyWarden.Api.Data;

public sealed class KeyWardenDbContext(DbContextOptions<KeyWardenDbContext> options) : DbContext(options)
{
    public DbSet<User> Users => Set<User>();
    public DbSet<Secret> Secrets => Set<Secret>();
    public DbSet<AccessRequest> AccessRequests => Set<AccessRequest>();
    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        // The database constraint also protects against duplicate registrations arriving together.
        modelBuilder.Entity<User>()
            .HasIndex(user => user.Username)
            .IsUnique();

        modelBuilder.Entity<Secret>(entity =>
        {
            entity.Property(secret => secret.Name).HasMaxLength(100);
            entity.Property(secret => secret.Description).HasMaxLength(1000);
            entity.Property(secret => secret.EncryptedValue).HasMaxLength(40000);
            entity.Property(secret => secret.Nonce).HasMaxLength(12);
            entity.Property(secret => secret.Tag).HasMaxLength(16);
            entity.HasOne<User>()
                .WithMany()
                .HasForeignKey(secret => secret.CreatedByUserId)
                .OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<AccessRequest>(entity =>
        {
            entity.Property(accessRequest => accessRequest.Reason).HasMaxLength(1000);
            entity.Property(accessRequest => accessRequest.Status).HasConversion<string>().HasMaxLength(20);
            entity.Property(accessRequest => accessRequest.DecisionNote).HasMaxLength(500);
            entity.HasOne<Secret>()
                .WithMany()
                .HasForeignKey(accessRequest => accessRequest.SecretId)
                .OnDelete(DeleteBehavior.Restrict);
            entity.HasOne<User>()
                .WithMany()
                .HasForeignKey(accessRequest => accessRequest.RequestedByUserId)
                .OnDelete(DeleteBehavior.Restrict);
            entity.HasOne<User>()
                .WithMany()
                .HasForeignKey(accessRequest => accessRequest.ApprovedByUserId)
                .OnDelete(DeleteBehavior.Restrict);
            entity.HasIndex(accessRequest => accessRequest.Status);
            entity.HasIndex(accessRequest => new
            {
                accessRequest.RequestedByUserId,
                accessRequest.SecretId,
                accessRequest.Status,
                accessRequest.ExpiresAt
            });
        });

        modelBuilder.Entity<AuditLog>(entity =>
        {
            entity.Property(log => log.Id).ValueGeneratedNever();
            entity.Property(log => log.Action).HasMaxLength(100);
            entity.Property(log => log.Details).HasMaxLength(4000);
            entity.Property(log => log.PreviousHash).HasMaxLength(64);
            entity.Property(log => log.Hash).HasMaxLength(64);
            entity.HasOne<User>()
                .WithMany()
                .HasForeignKey(log => log.UserId)
                .OnDelete(DeleteBehavior.Restrict);
        });
    }
}
