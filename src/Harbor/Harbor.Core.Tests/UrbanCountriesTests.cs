/*
 * Copyright (c) 2026 Harbor
 *
 * This file is part of Harbor, a GPL-3.0 derivative of ProtonVPN.
 *
 * Harbor is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Harbor is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 */

using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Harbor.Core.Tests;

[TestClass]
public sealed class UrbanCountriesTests
{
    private const string Sample = """
        [
          { "code": "US", "name": "United States", "servers": 42, "access": "ACCESSIBLE" },
          { "code": "AU", "name": "Australia", "servers": 3, "access": "ACCESSIBLE", "extra": 1 },
          { "code": "", "name": "Broken", "servers": 1, "access": "ACCESSIBLE" },
          { "code": "DE", "name": "Germany", "servers": 0, "access": "ACCESSIBLE" }
        ]
        """;

    [TestMethod]
    public void Parse_ReadsCountriesAndIgnoresEntriesWithoutACode()
    {
        IReadOnlyList<UrbanCountry> countries = UrbanCountries.Parse(Sample);

        CollectionAssert.AreEqual(
            new[] { "Australia", "Germany", "United States" },
            countries.Select(country => country.Name).ToArray());
    }

    [TestMethod]
    public void Parse_KeepsTheServerCount()
    {
        IReadOnlyList<UrbanCountry> countries = UrbanCountries.Parse(Sample);
        UrbanCountry australia = countries.Single(country => country.Code == "AU");

        Assert.AreEqual(3, australia.Servers);
        Assert.AreEqual("ACCESSIBLE", australia.Access);
    }

    [TestMethod]
    public void Parse_ReturnsNothingForAnEmptyList()
    {
        Assert.AreEqual(0, UrbanCountries.Parse("[]").Count);
    }
}
